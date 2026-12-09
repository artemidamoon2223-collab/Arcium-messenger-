//! The two layouts the network layer adds. Neither changes the X3DH
//! handshake or the Double Ratchet message format; both wrap them.
//!
//! `ENVELOPE_V1` is what the relay stores, and is visible to it:
//!
//! ```text
//! "ARN1"(4) kind(1) sender_identity_dh_pk(32) body
//!   kind 1: body = INITIATOR_HANDSHAKE_V2 (1652 bytes) || zero fill
//!           (any version: the version byte is body byte 0, the suite
//!           byte 1; one of another version or suite, version 1 included,
//!           is refused, below)
//!   kind 2: body = header(40) || ciphertext   (the unchanged message format)
//!   kind 3: body = HANDSHAKE_REFUSAL_V1 (129 bytes, with a MAC only the sender and the recipient can make or check) || zero fill
//! ```
//!
//! Every envelope is exactly as long as one of [`BUCKETS`]: the smallest that
//! holds it. A handshake or a refusal is filled with zeros after its body,
//! which has a fixed length, so a handshake is 2048 bytes and a refusal
//! 256; a receiver refuses any other length and any fill that is not zero. A message is filled inside its
//! ciphertext instead (`PAYLOAD_V2`), so the relay cannot tell the fill from
//! the content.
//!
//! `PAYLOAD_V2` is the plaintext inside a ratchet message, so the relay never
//! sees it:
//!
//! ```text
//! type(1) len(2) content(len) zero fill
//!   type 5 TEXT     content = application bytes
//!   type 6 RECEIPT  content = count(2) {message_id(32)}*   (count >= 1)
//!   type 7 OPEN     content = nothing
//!   type 8 GONE     content = count(2) {message_id(32)}*   (count >= 1)
//! ```
//!
//! The fill makes the message's envelope as long as one of [`BUCKETS`]. A
//! receiver refuses a plaintext of any other length, a `len` past its end, and
//! a fill that is not zero. A build that knows only `PAYLOAD_V1` discards
//! these types as unknown payloads, so it never shows a fill as text.
//!
//! `PAYLOAD_V1` (types 1 to 4: the same contents, with no `len` and no fill)
//! is no longer sent, but it is still read: what an older build committed
//! stays readable after the update (a text in the inbox, and a message in the
//! outbox, which is sent again as stored). Only the session's peer can make
//! one (the type is inside the AEAD). To be removed once no store holds a
//! `PAYLOAD_V1` record (docs/NET-MESSAGING.md, section 4).
//!
//! GONE names messages from the peer that arrived after their key was gone
//! and can never be decrypted (tracker R-21); the peer stops sending them.
//!
//! The sender field is not authenticated by the envelope. It only selects the
//! session; a message decrypts only under the session whose keys (and AD,
//! which binds both identity keys) produced it. A V2 relay stores an envelope
//! only from a connection authenticated as the key in that field
//! (`relay::protocol::ENVELOPE_SENDER`, which is its position here), so
//! there only the relay's operator can name another sender; a V1 relay
//! checks nothing.

use core_crypto::ratchet::{HEADER_SIZE, NONCE_SIZE};
use zeroize::Zeroizing;

use crate::CoreError;

pub const MAGIC: &[u8; 4] = b"ARN1";
const KIND_HANDSHAKE: u8 = 1;
const KIND_MESSAGE: u8 = 2;
const KIND_REFUSAL: u8 = 3;

// `PAYLOAD_V2`.
const TYPE_TEXT: u8 = 5;
const TYPE_RECEIPT: u8 = 6;
const TYPE_OPEN: u8 = 7;
const TYPE_GONE: u8 = 8;
// `PAYLOAD_V1`, read only.
const V1_TEXT: u8 = 1;
const V1_RECEIPT: u8 = 2;
const V1_OPEN: u8 = 3;
const V1_GONE: u8 = 4;

/// Receipts listed in one receipt message at most; also the most ids one
/// GONE message names.
pub const MAX_RECEIPT_IDS: usize = 256;

/// The only lengths, in bytes, of an envelope this layer sends: powers of two
/// from 256. The largest holds a text of `chat::MAX_TEXT_LEN` and is below
/// the relay's limit, `relay::protocol::MAX_ENVELOPE`.
pub const BUCKETS: [usize; 8] = [256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
const LARGEST: usize = BUCKETS[BUCKETS.len() - 1];
const _: () = assert!(LARGEST <= relay::protocol::MAX_ENVELOPE);

/// The clear part of every envelope: magic, kind and sender.
const ENVELOPE_HEADER: usize = 4 + 1 + 32;
/// The Poly1305 tag the ratchet's AEAD adds to every ciphertext.
const AEAD_TAG: usize = 16;
/// What a message envelope holds besides its payload: the clear part, then
/// the ratchet header, nonce and tag (`core_crypto::ratchet`).
const MESSAGE_OVERHEAD: usize = ENVELOPE_HEADER + HEADER_SIZE + NONCE_SIZE + AEAD_TAG;
/// `type || len` of a `PAYLOAD_V2`.
const PAYLOAD_HEADER: usize = 3;
/// Most content bytes one message holds: a text up to this long fits the
/// largest bucket.
pub const MAX_CONTENT: usize = LARGEST - MESSAGE_OVERHEAD - PAYLOAD_HEADER;
const _: () = assert!(MAX_CONTENT <= u16::MAX as usize);

/// The smallest of [`BUCKETS`] that holds `len` bytes; `None` past the
/// largest.
fn bucket(len: usize) -> Option<usize> {
    BUCKETS.into_iter().find(|&b| len <= b)
}

/// Whether `len` is one of [`BUCKETS`].
fn on_bucket(len: usize) -> bool {
    bucket(len) == Some(len)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    Handshake {
        sender: [u8; 32],
        handshake: Vec<u8>,
    },
    Message {
        sender: [u8; 32],
        wire: Vec<u8>,
    },
    /// The sender could not answer a handshake of ours. The body is checked
    /// (signature, keys, which handshake) by whoever receives it, not here.
    Refusal {
        sender: [u8; 32],
        refusal: Vec<u8>,
    },
    /// A handshake envelope of one of [`BUCKETS`] whose version or cipher
    /// suite (body bytes 0 and 1) this build does not support: a later
    /// build's. `body` is everything after the clear part, fill included,
    /// unparsed; a refusal names it by its sha256
    /// (`RefusalReason::UnsupportedVersion`, docs/NET-MESSAGING.md,
    /// section 6).
    UnsupportedHandshake {
        sender: [u8; 32],
        body: Vec<u8>,
    },
}

impl Envelope {
    pub fn sender(&self) -> [u8; 32] {
        match self {
            Envelope::Handshake { sender, .. }
            | Envelope::Message { sender, .. }
            | Envelope::Refusal { sender, .. }
            | Envelope::UnsupportedHandshake { sender, .. } => *sender,
        }
    }

    /// The envelope's bytes. A handshake or a refusal is filled with zeros
    /// to its bucket here; a message already is a bucket long, its fill being
    /// inside the ciphertext ([`Payload::encode`]). The fill is fixed, so the
    /// same body always gives the same bytes, and the relay stores a
    /// retransmission once.
    pub fn encode(&self) -> Vec<u8> {
        let (kind, sender, body) = match self {
            Envelope::Handshake { sender, handshake } => (KIND_HANDSHAKE, sender, handshake),
            Envelope::Message { sender, wire } => (KIND_MESSAGE, sender, wire),
            Envelope::Refusal { sender, refusal } => (KIND_REFUSAL, sender, refusal),
            Envelope::UnsupportedHandshake { sender, body } => (KIND_HANDSHAKE, sender, body),
        };
        let len = ENVELOPE_HEADER + body.len();
        let total = match kind {
            KIND_MESSAGE => len,
            _ => bucket(len).unwrap_or(len),
        };
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(MAGIC);
        out.push(kind);
        out.extend_from_slice(sender);
        out.extend_from_slice(body);
        out.resize(total, 0);
        out
    }

    /// `None` for anything that is not a well-formed `ENVELOPE_V1`. A
    /// handshake or a refusal must be exactly the bucket of its fixed length,
    /// with only zeros after its body. A message is checked once decrypted
    /// ([`Payload::decode`]). A handshake envelope of one of [`BUCKETS`]
    /// whose first two body bytes are not the supported version and suite
    /// is [`Envelope::UnsupportedHandshake`], whatever follows them.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < ENVELOPE_HEADER || &bytes[..4] != MAGIC {
            return None;
        }
        let sender: [u8; 32] = bytes[5..37].try_into().expect("32 bytes");
        match bytes[4] {
            KIND_HANDSHAKE
                if on_bucket(bytes.len())
                    && crate::check_version_and_suite(bytes[ENVELOPE_HEADER], bytes[ENVELOPE_HEADER + 1])
                        .is_err() =>
            {
                Some(Envelope::UnsupportedHandshake {
                    sender,
                    body: bytes[ENVELOPE_HEADER..].to_vec(),
                })
            }
            KIND_HANDSHAKE => Some(Envelope::Handshake {
                sender,
                handshake: fixed_body(bytes, crate::INITIATOR_HANDSHAKE_V2_LEN)?,
            }),
            KIND_MESSAGE => Some(Envelope::Message {
                sender,
                wire: bytes[ENVELOPE_HEADER..].to_vec(),
            }),
            KIND_REFUSAL => Some(Envelope::Refusal {
                sender,
                refusal: fixed_body(bytes, crate::HANDSHAKE_REFUSAL_V1_LEN)?,
            }),
            _ => None,
        }
    }
}

/// The body of the handshake envelope this build sends for `handshake`:
/// the handshake and its fill, everything after the clear part. What a
/// refusal of reason 4 names by its sha256.
pub fn padded_handshake_body(handshake: &[u8]) -> Vec<u8> {
    let env = Envelope::Handshake {
        sender: [0; 32],
        handshake: handshake.to_vec(),
    };
    env.encode()[ENVELOPE_HEADER..].to_vec()
}

/// The body of a handshake or refusal envelope, `len` bytes long: the
/// envelope must be the bucket of that length, with only zeros after it.
fn fixed_body(bytes: &[u8], len: usize) -> Option<Vec<u8>> {
    let end = ENVELOPE_HEADER + len;
    if bucket(end) != Some(bytes.len()) || bytes[end..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(bytes[ENVELOPE_HEADER..end].to_vec())
}

#[derive(Clone, PartialEq, Eq)]
pub enum Payload {
    Text(Zeroizing<Vec<u8>>),
    Receipt(Vec<[u8; 32]>),
    Open,
    /// Messages of the peer's that arrived here after their key was gone.
    Gone(Vec<[u8; 32]>),
}

/// A text is the application's plaintext, and `Zeroizing` derives `Debug` over
/// its contents: the variant is shown, the text is not. Accidental formatting
/// and logging only.
impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Payload::Text(_) => f.debug_tuple("Text").field(&"<redacted>").finish(),
            Payload::Receipt(ids) => f.debug_tuple("Receipt").field(ids).finish(),
            Payload::Open => f.write_str("Open"),
            Payload::Gone(ids) => f.debug_tuple("Gone").field(ids).finish(),
        }
    }
}

impl Payload {
    /// The `PAYLOAD_V2` bytes, filled with zeros so that the message's
    /// envelope is exactly as long as one of [`BUCKETS`]. Zeroized on drop:
    /// for a text this is the application's plaintext. `InvalidArgument`
    /// when even the largest bucket cannot hold it (content longer than
    /// [`MAX_CONTENT`]), before anything is committed.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let ids: Vec<u8>;
        let (kind, content): (u8, &[u8]) = match self {
            Payload::Text(t) => (TYPE_TEXT, t),
            Payload::Receipt(list) => {
                ids = encode_ids(list);
                (TYPE_RECEIPT, &ids)
            }
            Payload::Open => (TYPE_OPEN, &[]),
            Payload::Gone(list) => {
                ids = encode_ids(list);
                (TYPE_GONE, &ids)
            }
        };
        let envelope = bucket(MESSAGE_OVERHEAD + PAYLOAD_HEADER + content.len()).ok_or_else(|| {
            CoreError::InvalidArgument {
                msg: format!("a message holds at most {MAX_CONTENT} bytes"),
            }
        })?;
        let total = envelope - MESSAGE_OVERHEAD;
        // Allocated at its full length at once: no reallocation leaves a copy
        // of a text behind.
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.push(kind);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(total, 0);
        Ok(out)
    }

    /// `None` unless `bytes` is a whole `PAYLOAD_V2` of a known type: a
    /// length that puts its envelope on a bucket, a `len` within it, only
    /// zeros after the content, and for a receipt or GONE well-formed ids.
    /// A `PAYLOAD_V1` is read as before ([`decode_v1`]).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if let Some(V1_TEXT..=V1_GONE) = bytes.first() {
            return decode_v1(bytes);
        }
        if !on_bucket(MESSAGE_OVERHEAD + bytes.len()) {
            return None;
        }
        let (&kind, rest) = bytes.split_first()?;
        let len = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?) as usize;
        let content = rest.get(2..2 + len)?;
        if rest[2 + len..].iter().any(|&b| b != 0) {
            return None;
        }
        match kind {
            TYPE_TEXT => Some(Payload::Text(Zeroizing::new(content.to_vec()))),
            TYPE_RECEIPT => decode_ids(content).map(Payload::Receipt),
            TYPE_OPEN if content.is_empty() => Some(Payload::Open),
            TYPE_GONE => decode_ids(content).map(Payload::Gone),
            _ => None,
        }
    }
}

/// A `PAYLOAD_V1`, which this build never sends: `type || content`, the
/// content as in `PAYLOAD_V2` and all the rest of the bytes.
fn decode_v1(bytes: &[u8]) -> Option<Payload> {
    let (&kind, content) = bytes.split_first()?;
    match kind {
        V1_TEXT => Some(Payload::Text(Zeroizing::new(content.to_vec()))),
        V1_RECEIPT => decode_ids(content).map(Payload::Receipt),
        V1_OPEN if content.is_empty() => Some(Payload::Open),
        V1_GONE => decode_ids(content).map(Payload::Gone),
        _ => None,
    }
}

/// `count(2) || ids`, the content RECEIPT and GONE share.
fn encode_ids(ids: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 32 * ids.len());
    out.extend_from_slice(&(ids.len() as u16).to_be_bytes());
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

/// The ids of a RECEIPT or GONE content: 1 to [`MAX_RECEIPT_IDS`] of them,
/// nothing else after.
fn decode_ids(content: &[u8]) -> Option<Vec<[u8; 32]>> {
    let count = u16::from_be_bytes(content.get(..2)?.try_into().ok()?) as usize;
    let ids = &content[2..];
    if count == 0 || count > MAX_RECEIPT_IDS || ids.len() != count * 32 {
        return None;
    }
    Some(
        ids.chunks(32)
            .map(|c| c.try_into().expect("32 bytes"))
            .collect(),
    )
}

/// Client message ids of what the network layer sends through the durable
/// outbox. The first byte keeps the kinds apart; the application's own id
/// follows `b't'`.
pub mod client_id {
    pub const TEXT: u8 = b't';
    pub const RECEIPT: u8 = b'r';
    pub const OPEN: u8 = b'o';
    pub const GONE: u8 = b'g';
    /// Bytes of the handshake hash an OPEN id carries after `b'o'`.
    const OPEN_TAG_LEN: usize = 8;

    /// Whether `id` is in the space of ids above, which only the network
    /// layer may send under (`ArciumCore::send_message` refuses them): any
    /// text, receipt or GONE id, and an OPEN id in either form, `b"o"` alone
    /// (builds before per-session OPEN ids) or [`open`].
    pub fn is_reserved(id: &[u8]) -> bool {
        match id.first() {
            Some(&TEXT) | Some(&RECEIPT) | Some(&GONE) => true,
            Some(&OPEN) => id.len() == 1 || id.len() == 1 + OPEN_TAG_LEN,
            _ => false,
        }
    }

    /// The OPEN message of the session started with `handshake`: one per
    /// session, so a session that replaces an abandoned one with the same
    /// contact commits an OPEN of its own.
    pub fn open(handshake: &[u8]) -> Vec<u8> {
        let tag = crate::handshake_hash(handshake);
        [&[OPEN][..], &tag[..OPEN_TAG_LEN]].concat()
    }

    pub fn text(app_id: &[u8]) -> Vec<u8> {
        [&[TEXT][..], app_id].concat()
    }

    /// The receipt for `id`. `round` > 0 names a later receipt for the same
    /// message, sent because the peer sent the message again.
    pub fn receipt(id: &[u8; 32], round: u64) -> Vec<u8> {
        let mut out = vec![RECEIPT];
        out.extend_from_slice(id);
        if round > 0 {
            out.extend_from_slice(&round.to_be_bytes());
        }
        out
    }

    /// The GONE message naming `ids`: the same ids give the same client id,
    /// so naming them again commits nothing new. `round` > 0 names a later
    /// GONE for the same ids, sent because the peer sent one of them again.
    pub fn gone(ids: &[[u8; 32]], round: u64) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for id in ids {
            h.update(id);
        }
        let mut out = [&[GONE][..], &h.finalize()[..]].concat();
        if round > 0 {
            out.extend_from_slice(&round.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R-9: a V2 relay finds the sender where every kind of envelope puts
    /// it, so it stores what the app sends on a connection authenticated as
    /// that sender, and nothing naming another key.
    #[test]
    fn every_envelope_names_its_sender_where_a_v2_relay_reads_it() {
        let sender = [7u8; 32];
        for e in [
            Envelope::Handshake {
                sender,
                handshake: vec![2; 84],
            },
            Envelope::Message {
                sender,
                wire: vec![4; 60],
            },
            Envelope::Refusal {
                sender,
                refusal: vec![6; crate::HANDSHAKE_REFUSAL_V1_LEN],
            },
        ] {
            assert_eq!(&e.encode()[relay::protocol::ENVELOPE_SENDER], &sender, "{e:?}");
        }
    }

    /// What a payload of `content_len` content bytes should make, worked out
    /// apart from [`bucket`]: 117 bytes around the payload (37 clear, 40 of
    /// ratchet header, 24 of nonce, 16 of tag), `type || len`, then the
    /// smallest power of two from 256 that holds all of it.
    fn want_envelope(content_len: usize) -> usize {
        (117 + 3 + content_len).next_power_of_two().max(256)
    }

    /// A `PAYLOAD_V2` laid out by hand: `kind`, `len`, `content`, then zeros
    /// up to `total` bytes.
    fn framed(kind: u8, len: u16, content: &[u8], total: usize) -> Vec<u8> {
        let mut out = [&[kind][..], &len.to_be_bytes(), content].concat();
        out.resize(total, 0);
        out
    }

    /// A handshake body of `fill` bytes with the supported version and
    /// suite first (`decode` sets any other header apart).
    fn v2_body(fill: u8) -> Vec<u8> {
        let mut hs = vec![fill; crate::INITIATOR_HANDSHAKE_V2_LEN];
        (hs[0], hs[1]) = (crate::PROTOCOL_VERSION_V2, crate::CIPHER_SUITE_V2);
        hs
    }

    #[test]
    fn envelopes_and_payloads_round_trip_and_reject_malformed_bytes() {
        for e in [
            Envelope::Handshake {
                sender: [1; 32],
                handshake: v2_body(2),
            },
            Envelope::Message {
                sender: [3; 32],
                wire: vec![4; 60],
            },
            Envelope::Refusal {
                sender: [5; 32],
                refusal: vec![6; crate::HANDSHAKE_REFUSAL_V1_LEN],
            },
        ] {
            assert_eq!(Envelope::decode(&e.encode()), Some(e));
        }
        // A refusal envelope has exactly one length: the bucket of its body.
        let refusal_at = |len: usize| {
            let mut bytes = [b"ARN1".as_slice(), &[3], &[5; 32], &[6; crate::HANDSHAKE_REFUSAL_V1_LEN]].concat();
            bytes.resize(len, 0);
            bytes
        };
        assert!(Envelope::decode(&refusal_at(256)).is_some());
        for len in [37 + crate::HANDSHAKE_REFUSAL_V1_LEN, 255, 257, 512] {
            assert_eq!(Envelope::decode(&refusal_at(len)), None, "refusal envelope of {len} bytes");
        }
        assert_eq!(Envelope::decode(b"ARN1"), None);
        assert_eq!(
            Envelope::decode(&[b"XXXX".as_slice(), &[1; 40]].concat()),
            None
        );
        assert_eq!(
            Envelope::decode(&[b"ARN1".as_slice(), &[9; 40]].concat()),
            None
        );

        for p in [
            Payload::Text(Zeroizing::new(b"hi".to_vec())),
            Payload::Text(Zeroizing::new(vec![])),
            Payload::Text(Zeroizing::new(vec![0; 40])),
            Payload::Receipt(vec![[7; 32], [8; 32]]),
            Payload::Open,
            Payload::Gone(vec![[9; 32]]),
            Payload::Gone(vec![[1; 32]; MAX_RECEIPT_IDS]),
        ] {
            assert_eq!(Payload::decode(&p.encode().unwrap()), Some(p));
        }
        let small = 256 - 117;
        for bad in [
            vec![],
            framed(9, 0, &[], small),             // unknown type
            framed(6, 2, &[0, 0], small),         // zero receipts
            framed(6, 4, &[0, 1, 1, 2], small),   // truncated id
            framed(7, 1, &[0], small),            // OPEN with content
            framed(8, 2, &[0, 0], small),         // GONE naming nothing
            framed(8, 4, &[0, 1, 1, 2], small),   // GONE with a truncated id
        ] {
            assert_eq!(Payload::decode(&bad), None, "{bad:?}");
        }
    }

    /// `PAYLOAD_V1`, as an older build committed it (no `len`, no fill), is
    /// read as it was, its malformed forms refused as they were; this build
    /// never writes it.
    #[test]
    fn payload_v1_is_still_read_and_never_sent() {
        let id = |b: u8| [b; 32];
        let v1 = [
            (vec![1, b'h', b'i'], Payload::Text(Zeroizing::new(b"hi".to_vec()))),
            (vec![1], Payload::Text(Zeroizing::new(vec![]))),
            ([&[2u8, 0, 1][..], &id(7)].concat(), Payload::Receipt(vec![id(7)])),
            (vec![3], Payload::Open),
            ([&[4u8, 0, 1][..], &id(9)].concat(), Payload::Gone(vec![id(9)])),
        ];
        for (bytes, p) in v1 {
            assert_eq!(Payload::decode(&bytes), Some(p.clone()), "{bytes:?}");
            let sent = p.encode().unwrap();
            assert!((TYPE_TEXT..=TYPE_GONE).contains(&sent[0]), "{p:?} is sent as PAYLOAD_V2");
        }
        for bad in [
            &[2, 0, 0][..],   // zero receipts
            &[2, 0, 1, 1, 2], // truncated id
            &[3, 0],          // OPEN with a body
            &[4, 0, 0],       // GONE naming nothing
            &[4, 0, 1, 1, 2], // GONE with a truncated id
            &[9],             // a type neither layout has
        ] {
            assert_eq!(Payload::decode(bad), None, "{bad:?}");
        }
    }

    /// Every message and every envelope is exactly a bucket long, the
    /// smallest that holds it: a text of every length the layer accepts, a
    /// receipt and a GONE of every count, OPEN, a handshake and a refusal.
    /// A text the largest bucket cannot hold is refused.
    #[test]
    fn every_message_and_envelope_is_a_bucket_long() {
        let on_a_bucket = |len: usize, what: &str| {
            assert!(BUCKETS.contains(&len), "{what}: {len} bytes");
        };
        for len in 0..=MAX_CONTENT {
            let bytes = Payload::Text(Zeroizing::new(vec![0xA5; len])).encode().unwrap();
            let envelope = MESSAGE_OVERHEAD + bytes.len();
            assert_eq!(envelope, want_envelope(len), "text of {len} bytes");
            on_a_bucket(envelope, "text");
        }
        for over in [MAX_CONTENT + 1, MAX_CONTENT + 1000, 64 * 1024] {
            let refused = Payload::Text(Zeroizing::new(vec![1; over])).encode();
            assert!(matches!(refused, Err(CoreError::InvalidArgument { .. })), "text of {over} bytes");
        }
        for count in 1..=MAX_RECEIPT_IDS {
            let ids = vec![[3; 32]; count];
            for p in [Payload::Receipt(ids.clone()), Payload::Gone(ids)] {
                let envelope = MESSAGE_OVERHEAD + p.encode().unwrap().len();
                assert_eq!(envelope, want_envelope(2 + 32 * count), "{count} ids");
                on_a_bucket(envelope, "receipt or GONE");
            }
        }
        assert_eq!(MESSAGE_OVERHEAD + Payload::Open.encode().unwrap().len(), 256);
        let handshake = Envelope::Handshake {
            sender: [1; 32],
            handshake: vec![2; crate::INITIATOR_HANDSHAKE_V2_LEN],
        };
        let refusal = Envelope::Refusal {
            sender: [1; 32],
            refusal: vec![2; crate::HANDSHAKE_REFUSAL_V1_LEN],
        };
        // 37 + 1652 = 1689 bytes of handshake envelope: the 2048 bucket
        // (docs/PQ-HANDSHAKE-V2-DESIGN.md, section 4).
        assert_eq!((handshake.encode().len(), refusal.encode().len()), (2048, 256));
        // The sizes of the plan, in bytes of envelope.
        let text = |n: usize| MESSAGE_OVERHEAD + Payload::Text(Zeroizing::new(vec![b'x'; n])).encode().unwrap().len();
        assert_eq!(
            [text(2), text(27), text(1000), text(super::super::chat::MAX_TEXT_LEN)],
            [256, 256, 2048, 32768]
        );
        let receipt = MESSAGE_OVERHEAD + Payload::Receipt(vec![[1; 32]]).encode().unwrap().len();
        assert_eq!(receipt, 256);
    }

    /// Strict decoding: a fill that is not zero, a length past the end, and
    /// a size that is not a bucket are refused, for a payload and for the
    /// envelope of a handshake or a refusal alike.
    #[test]
    fn padded_bytes_are_decoded_strictly() {
        for text in [&b""[..], b"hello", &[0u8; 136], &[0xFF; 137], &[7; 1000]] {
            let good = Payload::Text(Zeroizing::new(text.to_vec())).encode().unwrap().to_vec();
            assert!(Payload::decode(&good).is_some());
            let filled = good.len() - 3 - text.len();
            if filled > 0 {
                // Every fill byte must be zero, the last one too.
                for at in [3 + text.len(), good.len() - 1] {
                    let mut bad = good.clone();
                    bad[at] = 1;
                    assert_eq!(Payload::decode(&bad), None, "fill byte {at} of {}", text.len());
                }
            }
            // A length one past the end of the payload.
            let mut bad = good.clone();
            bad[1..3].copy_from_slice(&((good.len() - 3 + 1) as u16).to_be_bytes());
            assert_eq!(Payload::decode(&bad), None, "len past the end, {}", text.len());
            // One byte more or less: no longer a bucket.
            assert_eq!(Payload::decode(&good[..good.len() - 1]), None);
            assert_eq!(Payload::decode(&[&good[..], &[0]].concat()), None);
            // The same content laid out in the next bucket up decodes; one
            // laid out in no bucket does not.
            let next = (MESSAGE_OVERHEAD + good.len()) * 2 - MESSAGE_OVERHEAD;
            let len = text.len() as u16;
            assert!(Payload::decode(&framed(TYPE_TEXT, len, text, next)).is_some());
            assert_eq!(Payload::decode(&framed(TYPE_TEXT, len, text, next - 1)), None);
        }

        for (kind, body_len, bucket) in [
            (1u8, crate::INITIATOR_HANDSHAKE_V2_LEN, 2048),
            (3, crate::HANDSHAKE_REFUSAL_V1_LEN, 256),
        ] {
            let body = if kind == 1 { v2_body(6) } else { vec![6; body_len] };
            let good = [b"ARN1".as_slice(), &[kind], &[5; 32], &body].concat();
            let mut padded = good.clone();
            padded.resize(bucket, 0);
            assert!(Envelope::decode(&padded).is_some(), "kind {kind}");
            // Unfilled, as an older build sent it.
            assert_eq!(Envelope::decode(&good), None, "kind {kind} unfilled");
            for at in [37 + body_len, bucket - 1] {
                let mut bad = padded.clone();
                bad[at] = 1;
                assert_eq!(Envelope::decode(&bad), None, "kind {kind} fill byte {at}");
            }
            for len in [bucket - 1, bucket + 1, 2 * bucket] {
                let mut bad = good.clone();
                bad.resize(len, 0);
                assert_eq!(Envelope::decode(&bad), None, "kind {kind} of {len} bytes");
            }
        }
    }

    /// A handshake envelope of a bucket length whose version or suite is not
    /// the supported pair is set apart, whole, for a refusal of reason 4,
    /// whatever its body holds; one with the supported header is decoded as
    /// strictly as before, and one of no bucket length is dropped.
    #[test]
    fn a_handshake_of_another_version_is_set_apart_whole() {
        let env = |header: [u8; 2], total: usize, fill: u8| {
            let mut e = [b"ARN1".as_slice(), &[1], &[5; 32], &header].concat();
            e.resize(total, fill);
            e
        };
        // Version 1 (an older build's), a later version, and unknown suites.
        for header in [[1, 1], [3, 3], [2, 1], [1, 2], [0, 0], [255, 255]] {
            for total in [256, 512] {
                for fill in [0, 9] {
                    let bytes = env(header, total, fill);
                    assert_eq!(
                        Envelope::decode(&bytes),
                        Some(Envelope::UnsupportedHandshake {
                            sender: [5; 32],
                            body: bytes[37..].to_vec()
                        }),
                        "{header:?} in {total} bytes"
                    );
                }
            }
            for total in [37 + 2, 121, 255, 257, 300, 511] {
                assert_eq!(Envelope::decode(&env(header, total, 0)), None, "{header:?} in {total} bytes");
            }
        }
        // The supported header: the same strict rules as before.
        let v2 = |total: usize, fill: u8| {
            let mut e = [b"ARN1".as_slice(), &[1], &[5; 32], &v2_body(0)].concat();
            e.resize(total, fill);
            e
        };
        assert!(matches!(Envelope::decode(&v2(2048, 0)), Some(Envelope::Handshake { .. })));
        for (total, fill) in [(2048, 1), (4096, 0), (1689, 0), (2047, 0), (2049, 0)] {
            assert_eq!(Envelope::decode(&v2(total, fill)), None, "v2 in {total} bytes, fill {fill}");
        }
        // What this build sends for a handshake is what a refusal of reason 4 names.
        let hs = vec![7u8; crate::INITIATOR_HANDSHAKE_V2_LEN];
        let sent = Envelope::Handshake { sender: [5; 32], handshake: hs.clone() }.encode();
        assert_eq!(padded_handshake_body(&hs), sent[37..].to_vec());
    }

    #[test]
    fn gone_client_ids_are_reserved_and_follow_their_ids() {
        let ids = [[1; 32], [2; 32]];
        assert_eq!(client_id::gone(&ids, 0), client_id::gone(&ids, 0));
        assert_ne!(client_id::gone(&ids, 0), client_id::gone(&ids[..1], 0));
        assert_ne!(client_id::gone(&ids, 0), client_id::gone(&ids, 1));
        assert_ne!(client_id::gone(&ids, 1), client_id::gone(&ids, 2));
        assert!(client_id::gone(&ids, u64::MAX).len() <= 64);
        assert!(client_id::is_reserved(&client_id::gone(&ids, 0)));
        assert!(client_id::is_reserved(&client_id::gone(&ids, 7)));
        assert!(client_id::is_reserved(b"g"));
    }

    #[test]
    fn client_ids_fit_the_durable_outbox_limit() {
        assert!(client_id::receipt(&[0; 32], 7).len() <= 64);
        assert_eq!(client_id::receipt(&[0; 32], 0).len(), 33);
        assert_eq!(client_id::text(b"x"), b"tx");
        // One OPEN id per session: `o` and eight bytes of the handshake hash.
        let (a, b) = (client_id::open(&[1; 84]), client_id::open(&[2; 84]));
        assert_eq!((a.len(), a[0]), (9, b'o'));
        assert_ne!(a, b);
        assert!(client_id::is_reserved(&a) && client_id::is_reserved(b"o"));
        assert!(!client_id::is_reserved(b"orphan") && !client_id::is_reserved(b"o1234567890"));
    }

    /// The bytes a payload encodes to, pinned: the outgoing path may change
    /// who owns them, never what they are. The encoding is a wiping owner.
    #[test]
    fn payload_bytes_are_pinned_and_held_in_a_wiping_owner() {
        fn wiping<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let binary: Vec<u8> = (0..=255).collect();
        let large = vec![0xA5; 16 * 1024];
        for text in [&b""[..], b"hello", "привет, ✓".as_bytes(), &binary, &large] {
            let encoded = Payload::Text(Zeroizing::new(text.to_vec())).encode().unwrap();
            wiping(&encoded);
            let total = want_envelope(text.len()) - 117;
            assert_eq!(*encoded, framed(5, text.len() as u16, text, total));
        }
        assert_eq!(*Payload::Open.encode().unwrap(), framed(7, 0, &[], 139));
        assert_eq!(
            *Payload::Receipt(vec![[7; 32], [8; 32]]).encode().unwrap(),
            framed(6, 66, &[&[0u8, 2][..], &[7; 32], &[8; 32]].concat(), 139)
        );
    }
}
