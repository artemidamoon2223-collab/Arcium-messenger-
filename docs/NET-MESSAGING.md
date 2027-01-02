# Network messaging — end-to-end encrypted messages between devices

Builds on S2-B2 (`docs/S2-B2-DURABLE-MESSAGING.md`): the durable outbox and
inbox, one committed transition per message, and the session lifecycle. This
layer only moves bytes that layer has already committed. It never encrypts,
decrypts or advances a ratchet on its own.

Code: `crates/relay` (relay, protocol, client), `crates/mobile-ffi/src/network.rs`
and `network/` (`NetworkMessenger`), `crates/mobile-ffi/src/contacts.rs` (contact cards).

**Protocol version.** This build speaks version 3 only (PR #321,
`docs/PQ-REKEY-V3-DESIGN.md`): version and suite bytes 3 and 3
(`crates/mobile-ffi/src/handshake.rs`, `WIRE_VERSION`). The first contact is
the hybrid handshake of `docs/PQ-HANDSHAKE-V2-DESIGN.md` with the version-3
bytes and labels: a 1,773-byte bundle and the 1,652-byte
`INITIATOR_HANDSHAKE_V3`, both carrying an ML-KEM-1024 part. Inside a session
the ratchet renews its keys with ML-KEM as well (section 4a). The per-contact
version floor, which only goes up, and the hold before confirmation
(`docs/PQ-VERSION-FLOOR-DESIGN.md`) are built but inert in this build, which
knows one version: every floor is 3, no floor record is written and no
session is held (`crates/mobile-ffi/src/version_floor.rs`). A store an
earlier build wrote is switched to version 3 once, before anything is sent
or received (section 10, "The switch to version 3").

## 1. Architecture

```
 device A                        relay (untrusted)                  device B
 NetworkMessenger ──TCP── SEND ──▶ mailbox[B] ──FETCH_AFTER/DELETE── NetworkMessenger
   │ outbox (S2-B2)             bundles[A], bundles[B]            │ inbox (S2-B2)
   └ ArciumCore ─ X3DH, Double Ratchet, encrypted store            └ ArciumCore
```

Alternatives considered:

| option | why not (now) |
|---|---|
| direct peer-to-peer | phones behind NAT cannot accept connections; an offline peer receives nothing |
| Tor onion services instead of a relay | phones cannot host a reachable service reliably, and an offline peer still receives nothing; Tor is used on top of the relay instead: a relay at an onion address is reached through arti embedded in the app (section 3a) |
| a third-party push or messaging service | an external account and service, which needs the owner's approval |
| **untrusted store-and-forward relay** | chosen: works with offline peers, runs locally and in CI, needs nothing external, and nothing about it is trusted |

The app speaks `RELAY_PROTOCOL_V2` to a V2 relay (`arcium-relay --keys
FILE`, section 3): TLS 1.3 with the relay's pinned key, and mailboxes only
for their authenticated owners. It is configured with the relay's connection
string, and `NetworkMessenger` authenticates as the device's identity key on
every connection that reads, deletes or publishes (the DH with the identity
secret is computed inside `ArciumCore`, which never hands the secret out).
`RELAY_PROTOCOL_V1` (`arcium-relay --insecure-dev-only` in place of
`--keys`: no TLS, no authentication, `host:port`; with neither argument the
relay refuses to start) is kept for development only: debug builds of
the app accept it, release builds accept V2 connection strings only
(`messaging/RelayRules.kt`), and the failure-injection tests (their TCP
proxy reads plaintext frames) and most of the Android emulator scenarios in
CI still use it; the two-device job ends with both emulators on a V2 relay.
Either way the relay is in memory unless started with `--db FILE`. With
it, every accepted envelope, deletion and bundle is committed to that SQLite file before
the request is answered, and a restart loads it (envelopes past the TTL are
dropped); a change that cannot be committed is not answered and the connection
closes, so the client retries. Deploying a public one is a separate decision.

## 2. Identity

A device has two identity keys: X25519 (sessions are keyed from it) and
Ed25519 (signs its prekeys; the signed object binds the X25519 key, F-2).

- `contact_card()` is `CONTACT_CARD_V1`: `0x01 || x25519_pk(32) || ed25519_pk(32)`.
  Cards are exchanged **out of band** (QR code, another channel) and compared
  with `contact_card_fingerprint` (16 bytes of
  `SHA-256("ARCIUM-CONTACT-CARD-V1" || card)`, in hex).
- `add_contact(card)` pins it. A different card for a pinned X25519 key is
  refused (`ContactIdentityChanged`); nothing is replaced silently. A card
  whose X25519 key has low order is refused (`InvalidContactCard`, tracker
  R-24): X3DH refuses such a key, so no session could be made with it. A
  card an older build pinned is not checked again, though adding it again
  (or renaming the contact that way) is refused.
- **One session handle per contact.** A session is stored under a handle,
  8 bytes of SHA-256 of the contact's X25519 key (`local_session_handle`),
  and the record under a handle names one key. Two given keys share a
  handle by chance with probability 2^-64; a pair made on purpose costs
  about 2^32 tries, and a key made to match a given contact's handle about
  2^64.
  `add_contact` refuses a card whose handle a pinned contact has
  (`SessionIdCollision`), and pins nothing. For two such contacts pinned by
  a build before that check, the session under the handle is the one the
  record names: the network layer compares the record with the contact's
  key before it acts on a session (`NetworkMessenger::handle_for`,
  `has_session_with`), so for the other contact there is no session:
  nothing is sent, read, marked or given up on the first one's session in
  its name, its texts stay queued, a round with a text queued for it reports
  that no session can be started, its handshake is dropped (reported here;
  the contact is not told) and its messages wait on the relay. Deleting either contact works; deleting the one that holds the
  handle frees it. Not covered: the comparison is made before the call it
  guards, not in that call's transaction; two processes on one database can
  each pin one of two such cards at the same moment; the raw session calls
  of the core take the handle alone, as before; and while no session holds
  the handle, the handshake recorded under it is the last one received from
  either contact, so one can displace the other's first contact (only the
  contact whose key a first message authenticates under gets the session).
  Sessions stored by the whole key would close these; that changes the stored records, and is not done here.
- **Initiator.** `start_session(peer)` fetches the peer's bundle from the relay
  and refuses it (`PeerIdentityMismatch`) unless both keys equal the pinned
  card. X3DH then checks the prekey signature under that pinned Ed25519 key.
- **Responder.** A handshake is considered only if its sender is a pinned
  contact and the initiator key inside the handshake equals that contact's
  X25519 key. Anything from an unknown sender is dropped. Both keys are
  public and the sender field is unauthenticated, so this only picks the
  contact: the handshake is recorded as provisional and creates no session.
  The session is created when the initiator's first message (OPEN)
  authenticates under the keys the handshake derives — which requires the
  secret of the pinned identity key, or a signed-prekey secret this device
  still holds (key-compromise impersonation, section 8; the signed prekey
  is rotated, tracker R-6) (S2-B2 section 4). The relay and Kotlin never
  decide that.
- **The core checks the card too.** The core's calls that start, record or
  complete a session refuse a peer the user did not pin, whoever calls
  them: `establish_session_initiator` refuses a bundle whose identity key is
  not a pinned contact (`UnknownContact`) or whose signing key differs from
  the pinned card (`PeerIdentityMismatch`), before X3DH runs;
  `establish_session_responder` (and recording a handshake beside a
  session) refuses a handshake whose initiator key is not a pinned contact
  (`UnknownContact`), before the prekey rules, and records nothing;
  `receive_message` creates no session from a recorded handshake whose
  initiator is no longer pinned (`UnknownContact`, nothing written). The
  card is read under the core's lock, which another core open on the same
  store does not share.

There is no trust on first use in the application. (The CI peer in
`tests/net_peer.rs` pins on first use; it is a test harness.)

## 3. Transport: the relay

`RELAY_PROTOCOL_V1` (`crates/relay/src/protocol.rs`): length-prefixed frames,
six operations — PUT_BUNDLE, GET_BUNDLE, SEND, FETCH, DELETE, FETCH_AFTER.
Exact decoding; frames up to 1 MiB, envelopes up to 64 KiB, bundles up to
2 KiB (formerly 1 KiB; room for the version-2 bundle of
`docs/PQ-HANDSHAKE-V2-DESIGN.md`, which a relay with the old limit refuses). The app uses it only in development (section 1).

**V2 (what the app uses).** `RELAY_PROTOCOL_V2` is
the same frames inside TLS 1.3, plus one operation, AUTH, and one error,
UNAUTHORIZED (`protocol.rs`, `auth.rs`, `tls.rs`):

- `arcium-relay keygen --out FILE --address HOST:PORT` makes the relay's
  Ed25519 TLS key and X25519 auth key, writes both secrets to a new file
  (mode 0600, never over an existing one) and prints the connection string
  `arcium-relay-v2:<host>:<port>:<tls_pin>:<auth_pk>`, where `tls_pin` is the
  SHA-256 of the TLS key's `SubjectPublicKeyInfo` (both in 64 lowercase hex
  digits; `address.rs` parses it strictly).
- The relay presents its TLS key as an RFC 7250 raw public key, so no
  certificate is involved. The client accepts the handshake only if that
  key's SHA-256 equals the pin, and checks the TLS 1.3 signature under it.
  No resumption, no early data, no SNI.
- After the handshake the relay sends `HELLO = 0x02 || challenge(32)`, fresh
  for every connection. To act for the owner `O` of a mailbox the client
  sends `AUTH O tag`, with
  `tag = HMAC-SHA256(k, challenge || exporter || O)`,
  `k = HKDF-SHA256(salt = "arcium-relay-auth-salt-v1", ikm = DH(id_sk, auth_pk), info = "arcium-relay-auth-v1")`,
  and `exporter` 32 bytes of this connection's TLS exported keying material
  (label `"arcium-relay-auth-v1"`). The relay checks it with
  `DH(auth_sk, O)`, in constant time. A tag is valid on its connection only;
  one AUTH is checked per connection. An owner key with the top bit set is
  refused (X25519 ignores that bit).
- Limits on both versions: at most 1024 open connections, 32 per address
  (`--max-connections`, `--max-connections-per-address`); one beyond is
  closed at once. An address here is an IPv4 address (also when it arrives
  as an IPv4-mapped IPv6 address) or an IPv6 /64 network: a host is given
  at least a /64 and can take any address in it, so counting each IPv6
  address by itself would let one host take every place. Several hosts
  behind one IPv4 address, or in one /64, share its 32 (so do all IPv4
  clients that reach the relay through one NAT64 prefix). A host that was
  given more than a /64 still takes every place: 32 of its /64 networks
  times 32 are the 1024, and a /56 or a /48 is a common allocation. A V2 connection must finish its TLS handshake within 10 s
  and make a valid AUTH within 60 s after it, or it is closed, whatever it
  asked meanwhile (GET_BUNDLE is answered within that time). A read or a
  write that waits 60 s closes the connection, and so does a request that is
  not answered in full 120 s after the answer before it (on V1, and on V2
  after AUTH): the 60 s a connection may stay idle and the 60 s the app gives
  a request at most (section 7). These times hold for the whole step, not for
  each read, so sending a byte at a time does not extend them. They do not
  stop a client that connects again, or one that makes AUTH with a key of its
  own and goes on asking, from holding places. A DELETE names at most 4096
  envelopes, as many as a mailbox holds and as one pass of the app deletes;
  more is refused with TOO_LARGE. The TLS key exchange is X25519 only.
- Until a V2 connection's AUTH is accepted (none yet, or a refused one), the
  relay keeps at most the first 65 bytes of a request frame, the length of
  AUTH; GET_BUNDLE, the only other request it answers then, is shorter. The
  rest of a longer frame passes through a fixed 4 KiB buffer and is dropped,
  and the frame is answered as it was when the relay held it whole:
  UNAUTHORIZED for a PUT_BUNDLE, a SEND and a well-formed DELETE,
  BAD_REQUEST for anything else. A frame announcing more than 1 MiB still
  gets no answer and closes the connection. So such a connection no longer
  makes the relay hold a frame of up to 1 MiB (tracker R-59); a connection
  that has made a valid AUTH, as any key may, still can. The app sends
  nothing longer before its AUTH is accepted (below). V1 has no AUTH and
  reads every frame whole.
- FETCH, FETCH_AFTER and DELETE need AUTH for the recipient, PUT_BUNDLE for
  the owner; otherwise UNAUTHORIZED, and nothing is read or changed. SEND
  needs AUTH as the envelope's sender: the relay stores an envelope only if
  its sender field (bytes 5..37 of `ENVELOPE_V1`,
  `relay::protocol::ENVELOPE_SENDER`) is the authenticated owner's key, and
  otherwise answers UNAUTHORIZED before it looks at the mailbox (tracker
  R-9). GET_BUNDLE needs none. First contact is unaffected: the initiator
  authenticates as itself.
- The app: a sync round and `publish_prekeys` make AUTH right after
  connecting, and use that one connection for everything they send, read,
  delete and publish, so every envelope
  it sends goes out on a connection authenticated as its sender;
  `start_session` (GET_BUNDLE only) makes none. A `sync` can open a second
  connection all the same: when it accepts a contact's refusal (section 6),
  it starts the new session at once while the round's budget lasts and the
  contact's room for answers allows it (`restart_after_refusal`; section 5;
  otherwise a later round does), and that
  `start_session` opens a connection of its own, without AUTH, for the one
  GET_BUNDLE, while the round's connection stays open; one more per refusal
  accepted in the round. No envelope goes out on it. The DH is `ArciumCore::identity_dh`, which
  refuses an all-zero output (a low-order auth key), as the relay client
  does too. A failed TLS handshake, a refused AUTH (its text starts
  `network: relay authentication failed:`) and an invalid connection string
  are network errors: the `sync` they happen in ends there, before any bundle
  or envelope is published, read or deleted. The app's round
  (`sync_conversations`) may then open a session with a contact
  (GET_BUNDLE, no AUTH) and call `sync` once more, so one round can try AUTH
  twice; the app's backoff then applies, as after any `network:` error. A
  string with the V2 prefix that does not parse is never tried as
  `host:port`. A V1 string is tried only as a well-formed `host:port`: a
  port from 1 to 65535, and a host that is an IPv6 address in brackets or a
  DNS name (labels of 1 to 63 ASCII letters, digits and `-`, none starting
  or ending with `-`; any case, final dots allowed), which includes an IPv4
  address (`network::check_v1`). Anything else is refused the same way,
  before any connection, so a string of that kind (`x.onion :7700`,
  `x.onion:1:7700`, `x.onion-:7700`) reaches neither Tor nor this device's
  resolver.
- Only the app's Kotlin side refuses V1 in release builds
  (`messaging/RelayRules.kt`, applied when a relay is set and again to the
  saved value at start). The Rust core accepts both versions in every build:
  one release `libarcium_core.so` serves every app variant.

V2 keeps the network from seeing keys and envelopes, keeps strangers from
reading, deleting or replacing a mailbox's contents, and keeps everyone but
the relay's operator from leaving an envelope that names another key as its
sender. It does not hide how full a mailbox is: any key may authenticate and
SEND as itself, and the count of SENDs accepted before FULL is the number of
free places, unless the relay-wide cap or the cap of that sender
(Retention, below) is reached first:
the relay answers FULL for those too, and for a relay out of sequence
numbers, with the same byte, and such a FULL says nothing about this
mailbox. That tells such a sender how many envelopes wait, and whether
the owner kept or deleted the sender's own messages, not those "from" anyone
else (section 8, R-9). Short of filling the mailbox, sending a stored
envelope again shows less than it did. A SEND that stores new bytes and a
SEND of bytes still stored for that recipient get the same answer, the one
byte OK, which carries no sequence number (`protocol.rs`); with `--db` both
are answered only after a commit to the database (for the second, its row is
written again, on V2 with the period of this SEND, `Disk::rewrite_envelope`); and stored bytes are
found by their SHA-256 in a per-mailbox index, not by comparing them with
every stored envelope, whose cost grew with the mailbox's contents
(`server.rs`, `Mailbox`). Before, the answer carried the stored envelope's
number, so its sender learned by sending it again whether it was still
there, and so when the owner's rounds ran. What still shows:

- FULL: a full mailbox answers new bytes FULL and stored bytes OK, so a
  sender who fills the mailbox still learns when the owner deletes (above).
- FULL from a sender's own cap (Retention, below) shows in which periods of
  a day the owner deletes a stranger's envelopes (tracker R-93). A stranger
  leaves envelopes with the owner, fills the rest of its own cap with
  envelopes to a key of its own, and then sends itself new bytes from time
  to time: once room comes back, the answer turns from FULL to OK. It comes
  back only at the relay's daily marks, the same for every sender, and for
  an envelope not at the first mark after it was last sent (Retention,
  below). So if the owner has a round in the period after the one an
  envelope was sent in, nothing shows when in that period it was, however
  many envelopes or keys the stranger uses and however it spaces them.
  What does show: whether there was such a round; and, a period late, when
  the owner's last round was before a whole period without one, to within
  the spacing of envelopes the stranger sent one by one before it. A relay
  that was down for a whole period, or whose clock jumped over one, makes
  such a period for every owner; and after its clock was set back by hours
  and it was restarted, answers can differ within a period. Sending
  an envelope itself again is answered OK, deleted or not, while its room is
  kept. Before this the answer changed at the moment of the DELETE. Nothing
  is shown about anyone else's envelopes. Not closed by it: the ways above
  and below that need no cap of a sender's own, and the relay-wide cap, under
  which a DELETE still makes room at once: whoever has filled the whole relay
  (with sixteen keys or more) sees that somebody deleted something.
- Answer time, to the extent measured: release build, loopback TCP, a
  4-vCPU Linux VM, envelopes alike but for their last bytes, `relay` tests
  `send_answer_times_still_stored_versus_deleted` and
  `send_answer_times_new_versus_duplicate` (ignored by default; they print,
  and assert nothing about time). The probe itself (a mailbox of 1000
  envelopes of 64 KiB, the stranger's resend while all are stored, and
  after the owner deleted them all, 21 rounds each): medians 681 and 725 µs
  with `--db`, 136 and 134 µs without; with the comparing search they had
  been 3796 and 701 µs, and 2877 and 152 µs. With `--db` the first commit
  after a large DELETE costs more, whatever it stores (1339 µs here), so the
  first SEND after the owner's round can show that a large DELETE has just
  happened. New and duplicate SENDs, 1000 pairs after 100 uncounted, in an
  order drawn per pair: for 1 KiB, medians 266 and 260 µs with `--db`, 43
  and 43 µs without; for 64 KiB, 523 and 576 µs with `--db` (p99 8686 and
  8665 µs, means 728 and 762 µs: WAL checkpoints, about 10 ms each, fall on
  either kind) and 122 and 142 µs without. A duplicate of 64 KiB is thus
  about 20–50 µs slower at the median. With strict alternation instead of
  a drawn order the checkpoint tail fell on one kind only, which kind
  depending on how the duplicate's row was rewritten; that was the rhythm,
  not the kind. Not measured: over a real network or Tor, on other disks,
  and with other traffic on the relay.
- The relay's one state lock: every request that reaches the relay's state
  (on V2, all but AUTH and refused requests) waits while another holds it,
  and the owner's DELETE holds it until its commit is on disk (tracker
  R-28). So a stranger who stored junk can learn when the owner's round
  deleted it without sending anything, by timing any request, such as
  GET_BUNDLE, which needs no AUTH. Measured once on loopback with `--db` (in
  a review of this change): a bystander's GET_BUNDLE answered in at most
  261 µs before, and in 441,093 µs during one DELETE of 1000 envelopes of
  64 KiB, which took 441 ms. That the wait grows with the amount of junk
  deleted is inferred, not measured. Shortening it belongs to R-28. The
  relay-wide expiry (Retention, below; tracker R-54) holds the lock too, at
  most once a minute while the relay-wide cap is reached, for a time that
  grows with the envelopes stored and with the mailboxes (the room of their
  map: up to about nine places for each mailbox held, since the map gives
  room back only once it holds fewer than half of the most it held). Measured
  once (in a review of that change, release build, not on a deployed
  relay): 117 ms through 1,000,000 envelopes none of which had expired,
  679 ms when all had, and 412 ms to delete 500,000 rows from the database.
  A sender at its own cap (Retention, below) causes that expiry too, at most
  once a minute as well. With `--db`, every deletion of a stored envelope (a
  DELETE, an expiry) is followed, under the lock, by a checkpoint that cuts
  the database's write-ahead log (Retention, below): in one run on a server
  (release build, 20,000 envelopes stored, not a deployed relay) a SEND and a
  DELETE of one envelope took 0.84 to 0.87 ms together with it and 0.15 to
  0.56 ms without; a disk that is slow to sync takes longer.
- GET_BUNDLE needs no AUTH, so anyone learns whether a key has a bundle on
  this relay, and when it changes.
- FETCH and FETCH_AFTER results carry each envelope's sequence number, which
  is the relay's time in microseconds, counted from a random origin, when it
  stored the envelope (below). So the mailbox's reader learns when, relative
  to that origin, the relay stored each envelope in it: the time between any
  two of them stored in one run of the relay (without the host sleeping in
  between), to the microsecond. A number alone shows neither the date nor the
  wall clock, but one known point does: a reader who also knows, on its own
  clock, the time of one SEND in the same run (for example, one it made to its
  own mailbox and fetched) can convert every number of that run into time on
  its own clock, to within that SEND's round trip plus the drift between the
  two clocks since, unless the host slept in between (its monotonic clock
  stops while it sleeps, so later numbers fall short by that time). The host's
  wall clock, and so its offset, still does not show. On V2 that reader is the
  mailbox's owner, who now learns when each envelope sent to it was stored,
  also while it was offline (envelopes carry no send time; the app records
  when it received each), where the counter showed their order and count, not
  their times; or the relay's operator, who sees every time anyway. On V1, in
  development, anyone can read any mailbox, so anyone learns the same of every
  envelope still stored in it, also after the fact; with the relay-wide
  counter a V1 reader saw their order and count, not their times (except by
  probing at the time, between its own probes). The numbers no longer come
  from one relay-wide counter, which let a client that sends to its own
  mailbox and fetches count how many envelopes the relay stored for anyone in
  between (on a relay with two users, the other one's sends). Their gaps are
  now time, so that exact count, read passively from two numbers, is gone.
  What still shows:
  - Other stores, to an active prober. The time is read under the
    relay's one lock (`server.rs`, `State::number`, called from `handle`),
    so a gap that contains another store, or anything else holding the
    lock (such as the commit of a DELETE, the item above; inferred, not
    measured), is longer. A client that floods its own mailbox back to
    back can therefore still mark individual stores by others, though not
    read their number exactly. Measured once in a review of this change
    (release build, loopback, 4 vCPUs, two connections flooding their own
    mailbox while a third stored 200 envelopes): with `--db`, a gap
    containing one of those envelopes had a median of 551–575 µs against
    219–243 µs for gaps without one, and 166–177 of the 200 were above the
    95th percentile of the clean gaps (as were about 140 of 2,799 clean
    gaps); without `--db`, 37–42 µs against 27 µs. Simple estimators did
    not recover the count; better ones were not tried.
  - A burst of more than one envelope per microsecond gets consecutive
    numbers, which count the envelopes inside that burst. Measured once
    (release build, loopback, 4 vCPUs, 16 connections sending 256-byte
    envelopes as fast as they could, a probe not kept in the tests):
    without `--db`, 28 of 47,999 neighbouring numbers were consecutive,
    median gap 19 µs; with `--db`, none of 4,799, median gap 176 µs.
  - The rate of the relay host's clock. The random origin hides the host's
    wall clock and how long the relay has run, but gaps between numbers are
    the host's monotonic time. A client that stores envelopes to itself over a
    long time and compares the gaps with its own clock can estimate how
    fast the host's clock runs against its own (the drift of its
    oscillator, typically some parts per million; on a host where NTP
    corrects the wall clock gradually, which on Linux also changes the
    monotonic clock's rate, the corrected rate, so the size of a correction
    can show as a change of rate, though not the offset): a weaker fingerprint
    than a clock offset, which could still help link a relay at an onion
    address (section 3a) to a host seen elsewhere (inferred, not measured).
    Across a restart with `--db`, the gap is the time the relay ran,
    without the time from its last store to the restart (the idle time
    before the stop, and the time it was down). A client holding numbers
    from both sides of the restart can compute that missing time against
    its own clock, and so roughly when the restart was; it sees the
    dropped connection anyway.

  Only numbers kept per mailbox would remove the first two, at the cost of
  per-key state the relay keeps for as long as it runs (a counter per key
  that ever received an envelope). That is not done: clock-based numbers
  were chosen instead.
- The relay's operator still sees and can delete everything, and can store
  an envelope naming any sender.

So below, whoever can put envelopes "from" a contact in a mailbox (a
mailbox writer) is, on V2, the relay's operator, or whoever holds that
contact's identity secret; on V1, in development, it is anyone who reaches
the relay. V2 reuses
the identity X25519 key in one more DH context (the auth key derivation),
separated by its HKDF salt and label; that is not reviewed by a cryptographer
yet.

**Paging.** Each stored envelope gets a sequence number, a `u64` (the wire
format is unchanged). The number is an origin plus the microseconds of the
relay's monotonic clock since it started. If that is not above every number
given before, the envelope gets one above the last number instead
(`server.rs`, `State::number`). The wall clock is never read for a number.
The origin (`server.rs`, `origin`, `ORIGINS`):

- A relay without `--db`, a fresh database, and a database an earlier build
  numbered (with a counter from 1, or with the wall clock) start at a point
  drawn uniformly from 2^52 to 2^53 microseconds by the operating system's
  random number generator. The range is 52 bits wide (about 143 years), far
  more than any uptime, so a number by itself shows neither the wall clock
  nor how long the relay has run (except a bound too weak to matter: a
  number above 2^53 shows that the relay has run, in all, for at least the
  difference, more than 143 years at 2^54). One SEND whose time a reader
  knows on its own clock still converts every number of its run into time
  on that clock, within the bounds of the FETCH item above. Every point is
  above every wall-clock time in microseconds until 2112 and above every
  number those earlier builds gave. From at most 2^53, a relay reaches
  `i64::MAX`, the largest number SQLite and a Kotlin `Long` hold as signed
  values, only after about 292,000 years of running.
- A database whose next number lies in that range or above it: the relay
  goes on from that number (stored with every envelope and loaded at
  start), plus the time since the restart, with no new draw.

So numbers:

- within one run, only grow and never repeat, and a step of the wall clock,
  backwards or forwards, changes nothing;
- across restarts with `--db`, go on growing;
- across restarts without `--db`, start from a new random origin, so they
  may be lower than before the restart. That relay also loses every
  envelope at a restart. The app does not depend on it: its paging
  positions are kept in memory only, and put back to the beginning after
  any failed round (a restart breaks the connection) and after every round
  that reaches the end. After a round cut short just before such a restart,
  the next round may start past the new numbers and read them one round
  later (inferred). The two-device test drivers compare numbers within one
  run of one relay only.

A relay that would need a number above `u64::MAX` refuses SENDs with FULL
instead of wrapping. Before, the number came from one relay-wide counter
that started at 1. `FETCH_AFTER(recipient, after,
max)` returns the unexpired envelopes numbered above `after` in ascending
order: at most `max` and 256 (`MAX_FETCH`) of them, and no more than fit in
one frame, so at least 15 (`MIN_PAGE`, the number of 64 KiB envelopes that
fit) while more follow. FETCH is FETCH_AFTER with `after = 0`. Entries deleted
or expired between requests are absent; entries appended meanwhile have
larger numbers. Sequence numbers are transport positions: they are not
authenticated, say nothing about sender or delivery, and are never stored by
the client. Only FETCH and FETCH_AFTER results carry them; a SEND answer does
not. A relay built before FETCH_AFTER answers it with BAD_REQUEST, as
it answers every operation byte it does not know; the client reports that as
a failed sync and has no fallback to FETCH.

**Reading a mailbox (one sync round).** Two passes over the mailbox, each
paging forward from the start with FETCH_AFTER:

1. handshakes: every handshake is processed, everything else is skipped;
2. everything else, up to the last sequence number pass 1 reached (envelopes
   appended after that wait for the next round).

Handshakes go first so that a message whose handshake sits later in the
mailbox (a newer handshake behind an older first message, or behind many
kept envelopes) finds it recorded. After each pass the client deletes exactly
the envelopes that pass processed to completion (accepted, duplicate, or
dropped); envelopes kept for a missing handshake and envelopes of the other
kind stay, and paging moves past them. A round starts again from the
beginning, with one exception: after a round its time budget cut short
(section 7), the next round's passes start where that round's passes stopped,
so that both move on even when whole pages hold only kept envelopes. These
positions are held in memory only. They are a starting point chosen by the
untrusted relay, never evidence of anything: any failed round, and every
round that reaches the end of the mailbox, puts them back to the beginning,
and everything skipped is read again.

Bounds per round, whatever the relay does: each pass reads at most 4096
envelopes (`MAX_SCAN_ENVELOPES`, a whole mailbox) and at most 274 pages
(`MAX_SCAN_PAGES` = 4096 / 15 rounded up); so at most 548 FETCH_AFTER and 2
DELETE requests, at most one page (one 1 MiB frame) in memory, and at most
4096 envelopes decrypted or verified per pass. An honest relay stores an
envelope's bytes unchanged, so each is processed in one pass only: at most
4096 per round (8192 if the relay swaps an envelope's kind between the
passes). A pass also ends early on a page shorter than 15 or on reaching its
upper bound, so a mailbox of fewer than 15 envelopes costs two FETCH_AFTER
requests (one if it is empty). A relay that
returns more than asked for, or numbers that do not increase past the cursor,
ends the round with an error.

Bounds in time (section 7): every request, from writing it to reading the
whole answer, ends within 30 s (60 s for a relay at an onion address,
section 3a); a round stops starting requests after 120 s, except these.
Each pass still reads its first page, so a round that ran out moves both
passes on, and the next round continues with what is left. Each pass still
sends its one DELETE for what it processed, so nothing processed comes back
as a duplicate. The bundle's PUT, which opens every round, is not checked
against the budget either: in the second
`sync` of a conversation round, whose budget ends with that round's, it can
start past that end (section 7).

The price: kept envelopes are read again in both passes of every round, so a
round transfers up to twice the scanned part of the mailbox (at most
2 × 4096 × 64 KiB with the largest envelopes), where a single FETCH read at
most one page. Keeping a round bounded, not cheap, is what this provides.

**Retention.** An envelope stays in the recipient's mailbox until the recipient
deletes it, it is older than the relay's envelope lifetime (7 days by default;
its operator can set another with `--ttl-secs`, `docs/RELAY-DEPLOY.md`
section 9), or the relay stops without `--db` (with it, the
mailbox survives restarts; ages are computed from the host's wall clock at
load, so the host needs a correct clock). For that, the database keeps with
each envelope the host's wall-clock time, in milliseconds, at which the
relay accepted it (`stored_at_ms`), until the envelope's row is deleted (on
V2, in the row of its kept room for up to about two days more, below). No
client is sent it (the numbers in FETCH results come from the monotonic
clock, above), but whoever reads the file learns when each envelope still
stored arrived, by the wall clock. A mailbox holds at most 4096
envelopes, and all mailboxes together at most 1 GiB
(`RelayConfig::max_total_bytes`), counting for each envelope its bytes and
640 more, and 1792 for each mailbox that holds one: about what they take in
the relay's memory beside the bytes, rounded up (`ENVELOPE_COST`,
`MAILBOX_COST`), so that many small envelopes cannot take many times the
memory the cap names. On V2 the cap also counts 448 for each sender that has
an envelope stored or room kept (below; `SENDER_COST`), and the stored envelopes of one sender
count at most 64 MiB (`RelayConfig::max_sender_bytes`, `--max-sender-bytes`;
tracker R-54): each one its bytes and 2432 more, the two costs above as if
every envelope had a mailbox of its own, since a sender chooses its
recipients. The sender is the key the connection authenticated with, which
the stored envelope names (section 3); V1 knows no sender and has no such
cap. So one key holds at most a sixteenth of the default relay-wide cap,
whatever recipients it sends to; whoever makes sixteen keys still fills it
(a key costs nothing). The two caps are set apart: a relay whose
`--max-total-bytes` is lowered to 64 MiB or less needs `--max-sender-bytes`
lowered with it, or one key fills it again. A device at its own cap is
refused for every contact, its receipts included, until the daily mark at
which the room of deleted ones comes back, or until its envelopes expire. A
contact can work towards that: it draws answers from the device and deletes
them, and they take the device's room until such a mark. So the app bounds
what one contact can draw with texts, repeats, rekey offers and refused
handshakes (section 5, "The room for answers"; tracker R-97, R-98): with all
else a contact can draw at a bounded pace, about a seventh of the default cap
in two days (calculated, not run), so that takes about seven contacts
together, fewer the more the device sends itself.

The room of an envelope the recipient deleted goes on counting for its sender
until one of the relay's daily marks (`ROOM_PERIOD`, 24 hours apart;
`State::kept`): the first after the deletion, but not before the second
after the envelope was last sent; or until the envelope would have expired,
if that is sooner (tracker R-93). At the first mark after they were sent,
envelopes sent one by one over the period would show which of them the
recipient's last round had deleted, and so its time. The marks are the same
for every sender: marks of their own would let many keys narrow the time
down, and a random delay would average out over many envelopes. They lie at
a random distance from midnight UTC, drawn once for a database (once for
each start without one), so that the moment room comes back does not show
the host's wall clock. They do not move at a restart, and a restart gives
nothing back. A wall clock set forward across a mark passes it; one set back
keeps room longer, at most until its envelope would have expired. So what a
sender may send in about two days, stored or deleted since, is 64 MiB: about
24,900 envelopes of 256 bytes, 12,400 a day (texts of up to 135 bytes, and
receipts, one for all the texts of a round). Bytes sent again to the same
recipient while their room is kept are stored in that room, with the time
the envelope had at first, and count once, but their room waits from the
last time they were sent: a device sends an envelope again until it is
receipted, and an answer of FULL to it would show that it had been deleted.
The room kept for one envelope counts 320 under the relay-wide cap
(`KEPT_COST`), less than the envelope did, so a deletion still makes room
there at once. The first request after a mark gives the room back under the
relay's one lock: in one review, release build, 0.2 s with 300,000 rooms
kept and 2.3 s with 3,300,000, which is about what the default cap admits.

With `--db`, the room kept is a row of the database (`kept_room`): the
sender's key, the envelope's length, the time it was stored, the number of
the period in which the room comes back, and a hash of the recipient and the
envelope. So whoever reads the file learns, for up to about two days after a
deletion and until the next request after the mark, that this key had sent an envelope of that
length at that time, which the file did not hold before; not to whom, unless
they also have the envelope, and of the time of the deletion at most the
period. An envelope sent
again has the period of that in its own row (`sent_period`). The table and
the column are added when a relay of this build opens a database of an
earlier one; an earlier build ignores them, and leaves the rows of the table
until this build opens the file again.

A SEND
beyond any of them is refused with FULL,
never made room for by dropping an envelope younger than that lifetime. An older
one is dropped when its mailbox is next sent to or fetched from, and from
every mailbox when a SEND to a mailbox that is not full would pass the
relay-wide cap or what its sender may hold (at most once a minute), so
envelopes for keys nobody reads
hold those caps at most about a minute past their lifetime (tracker R-54);
until then they do. The capacity can be set lower (`--max-mailbox N`,
`RelayConfig::max_mailbox`), never higher: 4096 is what one round's scan
covers (`MAX_SCAN_ENVELOPES`), and `serve` refuses 0 or more than 4096 with
`InvalidInput` before starting anything, so no configuration of this relay
holds entries a round cannot reach. Identical bytes still stored for the
same recipient are not stored twice, and a SEND of them is answered as one of
new bytes is (above). A mailbox exists in the relay's memory only while it
holds an envelope: a refused SEND (TOO_LARGE, FULL, UNAUTHORIZED) adds none,
and one whose last envelope is deleted or expires is removed, so there are
at most as many mailboxes as envelopes stored, not as keys ever sent to
(tracker R-60). The relay-wide cap bounds that number: every envelope counts
its cost, also an empty one, which V1 stores, and every mailbox counts its
own.

With `--db`, when an envelope is deleted or expires, SQLite's
`secure_delete` overwrites its row in the database file, and the
write-ahead log, which still holds the pages written when the envelope was
stored, is checkpointed and cut to nothing before the deletion is answered,
and once more at a start (a relay that was killed leaves its log as it
was). Before this, `secure_delete` alone left such an envelope in the log
until SQLite wrote over it. What remains:

- The database file can still hold a copy. SQLite keeps what it moved
  within a page in that page's unused space, which `secure_delete` does not
  overwrite, until it uses the space again: the review of this change found
  whole deleted envelopes of 150 bytes in `relay.db` after their DELETE was
  answered, in 16 of 29 looks at a file under random SENDs and DELETEs (not
  with envelopes of 60 bytes, or of 300 to 2500). Rewriting the file
  (`VACUUM`) would remove them; not done.
- The log is cut, not overwritten: the blocks it had are free space of the
  file system, which may keep their bytes until it uses them again.
- A cut does not wait for another connection that reads the file (a
  backup, a `sqlite3` shell): every request would wait with it, under the
  relay's one lock. Then, and on any other error, the relay says so on
  stderr, the deletion stands, the log keeps what it held, and the cut is
  tried again a minute later at the earliest, by the next deletion, expiry
  or request for a mailbox that holds an envelope.

So this narrows what a reader of the disk finds; it does not replace an
encrypted disk (`docs/RELAY-DEPLOY.md`, section 1).

**Bundles.** The relay keeps one bundle per owner key, up to 2048 bytes
(`MAX_BUNDLE`), and all bundles together at most 256 MiB
(`RelayConfig::max_bundle_bytes`, `--max-bundle-bytes`; tracker R-43),
counting for each its bytes and 768 more (`BUNDLE_COST`, as the costs
above). A bundle has no lifetime of its own. A PUT_BUNDLE that would pass
the cap is still stored, and the bundles put longest ago are dropped for it,
from memory and in the same commit from the database; putting the stored
bundle again, which every round of a device does (section 6), counts as a
put. So a device that has been away longest loses its bundle first: until
it syncs again, GET_BUNDLE for it answers
NOT_FOUND and nobody can start a conversation with it (the sender's device
keeps the text and tries again each round). The bundle of a device that
syncs is put back by its next round at the latest. The relay does not refuse the
new bundle instead, because a device publishes its bundle first in every
round and ends the round on a refusal: a full store would then stop every
device. On V2 a PUT_BUNDLE needs AUTH as its owner, but any key can
authenticate as itself, so whoever makes keys can still push out the
bundles of devices that are away: about 95,000 puts of the largest size
replace the whole default store, each on a connection of its own (one AUTH
per connection), and done between two rounds of a device that syncs they
push its bundle out too, until its next round. Which bundles are gone also
tells whoever does this, by GET_BUNDLE, the order in which their owners
last put one, also a put of an unchanged bundle: more than "when it
changes" (section 3). The order is kept in memory only: after a restart it is
the order the bundles were first stored in, until their owners put them
again. A start with a lower cap than the file's bundles need drops the
first stored.

**Delivery does not depend on retention.** The sender keeps every text until
the recipient's receipt arrives, and sends it again after
`retransmit_after_ms`, then after twice as long each time, up to 5 minutes
(section 7). A relay that loses or restarts only delays delivery of
texts, and so does one that withholds them for less than `FAR_SKIP_WAIT`
(below; withholding longer, section 8). Receipts and GONE messages are
never sent again once
the relay has stored them, so losing them leaves gaps in the sender's
chain that nothing fills. A message more than `MAX_SKIP` (1000) positions
ahead of what the recipient read cannot be decrypted as usual; it is
deleted like any message that does not decrypt, and read when it comes
again (a text is sent again; a receipt or GONE message when the text it
answers is). Only for a gap nothing fills is it decrypted with a far
skip, up to `MAX_FAR_SKIP` (100,000) positions per chain (tracker R-14).
A far skip keeps the keys of only the last 1,000 positions it skips, so
it is tried only once the session has seen far messages of that chain for
`FAR_SKIP_WAIT` (10 minutes, twice the longest wait between
retransmissions) without accepting a message, and at the end of a message
pass in which it accepted none: by then a sender that keeps syncing has
sent again every text it still holds, and those that fill the gap are
read first. The wait is kept in the store (below), so a restart of this
device does not start it again. A session tries at most one far skip per sync round, and a
round at most four. A lost message from before the kept keys can never be read; it is
named back in a GONE message when it arrives (section 4), on the current
receiving chain, on one of the last 32 chains left (the chain a far skip
left included) or, on its second arrival, on an older one, unless reaching
it on an older one would need a far skip (section 8). More than 100,000 consecutive lost messages of one sending
chain still stop that direction for good; the way out is a reset of the
session on either device (option B, section 10), which gives up the texts
pending on the old session (`NotDelivered`).

The far-skip wait is the local record `farwait:v1/<handle>`
(`FAR_WAIT_RECORD_V1`, never sent): version (1) = 1, a count (1) of at
most `FAR_CHAINS_PER_SESSION` (4), then per chain the ratchet key a far
message named (32) and when one was first and last seen (8 each,
big-endian milliseconds of this device's clock). It is written when a
chain starts waiting, when its wait starts again, and when its last
sighting moved by a minute or more (the last sighting only orders the
chains for dropping); it is deleted when the session accepts a message,
when the network layer gives the session up (a reset, a restart by the
contact, an own unconfirmed session given up) and, in the same
transaction, with the contact. The exported `remove_session` does not
delete it, which leaves the same as a failed delete (below). The deletes after an accepted message and after a session is
given up are separate writes: a process death just before one, or a
delete that failed (reported in the round's errors when it follows an
accepted message; tried again at the next accepted message), leaves the
record. A far message of a chain it names may then be tried without the
full wait; after a session was given up the record names only that
session's chains, and the next session's first accepted message deletes
it. A record that does not decrypt or parse is read as no wait and
replaced at the next write. If the store cannot be read (or its lock is
poisoned), the session tries no far skip in that round, and the failure
is reported. A write that fails is reported, and the store keeps what it
held (a chain whose start it never took waits again after a restart);
the write is asked for again the next time a far message of that chain
is judged (one per session per pass). The wait is counted by this device's clock, also while the app is not
running (section 8).

`ENVELOPE_V1` (what the relay stores):
`"ARN1" || kind(1) || sender_x25519_pk(32) || body`, kind 1 = the 1,652-byte
`INITIATOR_HANDSHAKE_V3` followed by zeros (a 2,048-byte envelope; the 84-byte
`INITIATOR_HANDSHAKE_V1` before version 2), kind 2 = the unchanged
`header(40) || ciphertext`, kind 3 = a 129-byte `HANDSHAKE_REFUSAL_V1`
(section 6) followed by zeros. The sender field is unauthenticated and only picks the session; a
message decrypts only under the session (keys and AD) that produced it, and a
refusal counts only if its tag checks for the sender's pinned identity key and
ours.

**A handshake of another version** (`Envelope::UnsupportedHandshake`). A
kind-1 envelope that is one of the eight sizes below and whose first two body
bytes are not this build's version and suite (both 3; versions 1 and 2
are refused like any other) is set apart before its
length is checked: it is an earlier or a later build's handshake, whatever
its length and fill. From a pinned contact it is answered with a refusal of reason 4 and
deleted (section 6); from anyone else it is deleted unanswered. A kind-1
envelope with the supported header that is malformed (wrong length, a fill
that is not zero), one of no listed size, and an envelope of an unknown kind
are still deleted in silence. The rules every later version keeps, so that
this build can recognise and answer it: an envelope starts with the magic
`ARN1` and is one of the eight sizes (anything else is deleted in silence);
the handshake stays kind 1; its version byte is body byte 0 (envelope byte
37) and its suite body byte 1; the sender stays at envelope bytes 5..37 and
is the sender's X25519 identity key, the one pinned from its card; a refusal
of reason 4 names the handshake by the sha256 of the whole envelope body
after byte 37, fill included; the refusal stays kind 3 with the 129-byte
layout and the MAC of section 6, keyed by the two pinned X25519 identity
keys, so a later build can still read and check one from this build; and a
bundle keeps its version at byte 0 and its suite at byte 1, and stays within
the relay's `MAX_BUNDLE` (2 KiB; this build sets no upper limit on a bundle
it fetches, and reads the version before the length). Downgrade: neither a bundle's nor a
handshake's version is authenticated before it is read, so a later build
that falls back to an older version on a refusal of reason 4, or on an older
bundle the relay replays, gives the relay the means to hold two later builds
on the older version. Version 2 answered that with a per-contact floor that
only goes up (`docs/PQ-VERSION-FLOOR-DESIGN.md`); this build knows one
version and refuses every other, so it never falls back and the floor holds
nothing back here (that design, section 4).
A later build must also keep retransmitting a handshake that is not yet
confirmed, as this one does: the answer and the note here are limited to
one per contact per 10 minutes, so a single handshake may get neither. A
bundle is likewise checked for its version and suite before its length (`unpack_prekey_bundle`; `unpack_initiator_handshake` the same): a
bundle of another version is `UnsupportedProtocolVersion` at any length, a
version-3 one of a wrong length still `InvalidPrekeyBundle`.

**Length padding** (`network/wire.rs`, `BUCKETS`). Every envelope the network
layer sends is exactly 256, 512, 1024, 2048, 4096, 8192, 16384 or 32768 bytes
long: the smallest of these that holds it. Not padded: a message committed
through the exported raw `ArciumCore::send_message` (`messaging_api.rs`),
which carries the caller's bytes as they are and which `publish_pending` sends
like any other; the Android app's screens do not call it (its Kotlin wrapper,
`MessageRepository.sendToPeer`, is called only from instrumentation tests,
and `sendMessage` from a debug crash-test provider). The largest is half the relay's 64 KiB
limit, so the relay takes every size unchanged. A handshake is followed by
zeros up to 2,048 bytes and a refusal up to 256; a receiver drops one of any other length or
with a fill that is not zero, and uses the body of fixed length. A message is
filled inside its ciphertext (`PAYLOAD_V2`, section 4), so the relay cannot
tell the fill from the text. A text of up to 135 bytes, OPEN, a receipt, a
GONE naming up to 4 ids and a refusal are all 256 bytes (a receipt names
all the messages of a round that have none, section 5, and has the size of a
GONE with as many ids, so one for more than 4 shows roughly how many they
are; a text of 136 bytes
fitted before version 3, which adds one byte of control prefix inside every
ciphertext, section 4); a handshake is 2,048 bytes (256 before version 2),
and so is a rekey carrier (section 4a); a text
of 1,000 bytes is 2,048, and one of 16,384 bytes (the longest a conversation
accepts) is 32,768. Before padding a text took 118 bytes plus its length, a
receipt 152, a handshake 121 and a refusal 166. The fill is always zeros, so a
retransmission is the same bytes as before and the relay stores it once. A
text longer than 32,647 bytes (32,648 before version 3; possible only through `send_text`) does not fit
the largest size and is refused before it reaches the outbox; so is a
plaintext of the raw `send_message` longer than that (tracker R-26), which
keeps each of its unpadded messages within the relay's limit. A pending
message whose envelope is longer than the relay stores is given up unsent
(section 7); since the switch to version 3 deleted every outgoing message an
earlier build committed (section 10), only one committed through the raw
`send_message` before it was bounded could be such a message, and none
remains after the switch.

A receiver checks a message's size on its envelope: a kind-2 envelope that is
not one of the eight sizes is dropped as malformed before anything is
decrypted (`Envelope::decode`). It cannot be checked later, since the ratchet
hands this layer the payload without its control prefix (version 3; design
section 4.3). A record that enters the inbox through the exported
`receive_message` has no envelope, so no size rule applies to it; its payload
is still checked as section 4 says.

Padding hides from the relay and the network the exact length of a text, and
whether an envelope of the smallest size is a short text, a receipt, OPEN, a
small GONE or a refusal, and whether a 2,048-byte one is a text or a rekey
carrier, as far as sizes tell (a handshake is 2,048 bytes and shows by its
kind byte). It does not hide:
the kind byte (offset 4, so a handshake or a refusal is still seen as one);
the ratchet header, which travels in the clear (its ratchet key, the
previous chain's length and the position: turns, gaps and positions show);
timing (a receipt usually goes out in the round its text arrived, OPEN right
after its handshake; either waits for a later round when the round's budget
runs out before it is sent, when the relay refuses to store it or its
recipient is waiting after such a refusal, or when the round fails first,
section 7); how many envelopes there are; and which of the eight sizes a
long text has. Messages committed through the raw `send_message` are sent
unpadded (above); messages an older build committed were too, until the
switch to version 3 gave them up (section 4).

**What the relay and the network see:** the recipient's and sender's X25519
identity keys, when each device connects (the Android app's pace: section
10, "When a round runs"), envelope sizes (for what the
network layer sends, one of the eight above) and timing, every
published bundle, the handshake bytes, and that a refusal was sent and its
reason byte (inside the authenticated bytes, which the relay can read but not
change). Reason 4 thus tells whoever reads the initiator's mailbox (the
relay's operator; on a V1 relay, in development, anyone) that the refuser
does not support the initiator's handshake version. The reason byte does not
say whose build is older: this build answers a handshake of an earlier
version (1 or 2), of a later version and of another suite with the same
reason 4. The handshake's own version byte, in the clear in the refuser's
mailbox while it waits there, shows that mailbox's reader which it was. A refusal shows that its sender answered a handshake naming the
recipient, so whoever reads the mailbox learns that the sender has the
recipient as a contact; but the refusal is no proof of it to anyone else (see
section 6). They do
not see plaintext, identity
or prekey secrets, ratchet state or checkpoints. There is no anonymity
towards the relay: it can link sender, recipient and time of every message.
With a relay at an ordinary address, a network observer sees only
connections, their sizes and timing (with V1, in development, it sees the
same as the relay), and the relay sees this device's IP address. With a relay
at an onion address (section 3a), the relay does not learn this device's
address, and an observer of this device's network sees connections to Tor,
not to the relay.

## 3a. A relay at an onion address (Tor)

A relay whose host is an onion name (`*.onion`, in a V2 connection string or,
in development, a V1 `host:port`) is reached only through the Tor client
embedded in the app (arti 0.49, `core-transport`; `mobile-ffi`
`network::tor`), never directly: the name is never handed to this device's
resolver, and no TCP connection is made to it. A relay at any other host is
reached directly, as before. Nothing switches between the two: the address
the user entered decides (decision D-189). Over the Tor stream the protocol is
unchanged: for a V2 string, TLS 1.3 to the pinned key, HELLO, AUTH (section
3). For a V1 `host:port` (development; release builds of the app refuse it)
it is V1 as it is: plain frames on the Tor stream, with no TLS of the
relay's, no HELLO and no AUTH, so nothing but Tor's own encryption between
this device and the onion service covers them.

- **One Tor client per process**, started by the first connection to an onion
  relay, which waits for it (`core_transport::BOOTSTRAP_TIMEOUT`, 120 s); a
  connection that comes meanwhile waits for that start. The client then stays
  for the life of the process. A start that fails (no network, a timeout, a
  panic inside it) fails that connection; for the next 60 s (`network::tor::RETRY_AFTER`)
  every connection to the onion relay fails at once with the same error, and
  the first one after that starts Tor again. Nothing is tried directly
  meanwhile.
- **Its state** (arti's state and directory cache) lives in `tor/` next to the
  store file: on Android in the app's own files directory, which Android does
  not clear as it may a cache, and which the app excludes from backup and
  device transfer (`data_extraction_rules.xml`).
- **ring** is the process's rustls provider, installed once when an
  `ArciumCore` opens, before any Tor client exists (decision D-193); the relay
  client passes ring to its own TLS configuration in any case.
- **Bounds** (decision D-194, starting values, to be tuned with a real Tor
  network): the stream may take 60 s to open (a rendezvous circuit is built
  first); each request as a whole 60 s instead of 30 s; every read and write
  keeps `timeout_ms`; the TLS handshake and HELLO keep their 30 s; a round
  keeps its 120 s budget, counted from when its connection is open (section
  7), so neither Tor's start nor the wait for the stream uses it up; a
  `sync_conversations` round has that budget as a whole, and the wait for
  each further connection it opens counts against it. The
  relay closes a V2 connection whose TLS handshake takes more than 10 s
  (section 3); over a rendezvous circuit that limit is tighter than the
  client's, and may need raising on a relay that serves over Tor (plan step
  4.2). So may its limit of 32 connections per address
  (`max_connections_per_address`): behind its own Tor, such a relay sees
  every client as one local address, so all of them share it. Before a round's first budget check, its connection can take up to
  Tor's start (120 s), the stream (60 s), TLS and HELLO (30 s), AUTH and the
  bundle's PUT (60 s each): about 330 s at worst, against about 100 s for a
  relay at an ordinary address (connect 10 s for all the addresses of its
  name together, tried in the resolver's order until one accepts, each with
  an equal share of the time left; TLS and HELLO 30 s, AUTH and PUT 30 s
  each; its name lookup has no bound, tracker R-4).
- **Isolation** (decision D-195): every stream to the relay is in one Tor
  isolation group of its own. Traffic that must not be linked to the
  device's mailbox would need another group.
- **An update the Tor network requires.** When the Tor network lists as
  required a protocol this version of arti lacks, arti (0.48 and 0.49) ends the whole
  process once (`std::process::exit(1)`), from a running client; it has saved
  the requirement in its directory cache before that. Every later start then
  fails at once (`core_transport::TransportError::NeedsUpdate`): connections
  to the onion relay fail with "Tor needs an app update", and
  `tor_state()` is `NeedsUpdate`, until an app update brings an arti that
  implements the protocol. If the cache is lost, the next start can end the
  process once more (decision D-199).
- **`tor_state()`** tells the app whether the process's client is not
  started, starting, running, needs an update, or failed its last start. It
  answers at once, also while Tor starts: it never waits for a start.
- **What the app shows** (Settings, under the saved relay): "Without Tor:
  the relay sees your IP address." for a relay at an ordinary address;
  "Through Tor: the relay does not see your IP address." and Tor's state,
  read every second while Settings is on screen and the app is visible, for
  a relay at an onion address. The app tells the two apart by the core's rule, written again in
  Kotlin (`relayGoesThroughTor` in `RelayRules.kt`, with the core's test
  cases); the core alone decides the route.

What Tor adds and what it does not: the relay does not learn this device's
IP address, an observer of this device's network does not learn which relay
it talks to, and the relay, an onion service, does not show devices where it
runs (running it as one: plan step 4.2, the relay's side). The relay still
sees all it sees in section 3: identity keys, timing, sizes, and which
mailbox a connection reads and sends from.

Not verified here: a real Tor network (no CI job reaches one; the tests use a
stand-in for Tor, `mobile-ffi` `tests::relay_onion`), and Tor on Android
(bootstrap time, data and battery use, arti's check of the permissions of the
app's directory).

## 4. Messages inside the ratchet

`PAYLOAD_V2` is what each ratchet message holds after its control prefix:
`type(1) || len(2) || content || zeros`, the zeros making the message's
envelope one of the sizes of section 3. The control prefix (version 3,
`core_crypto::ratchet`; design section 4.2) is written and read by the
ratchet, inside the AEAD, and this layer never sees it: one byte (0, no
control block) on every message but a rekey carrier, whose prefix holds an
offer (1,574 bytes) or an answer (1,573 bytes; section 4a). The sender's fill
counts it. A receiver checks the size on the envelope before decrypting
(section 3) and refuses a payload with a `len` past its end or a fill that is
not zero (the message is then discarded as an unknown payload). No type is
0, 17 or 18, the control types of the prefix.

| type | content | consumed by |
|---|---|---|
| 5 TEXT | application bytes | the application (`received_texts`, `mark_read`) |
| 6 RECEIPT | count(2), then 1–256 message ids | the network layer |
| 7 OPEN | nothing | the network layer |
| 8 GONE | count(2), then 1–256 message ids | the network layer |
| 9 REKEY | nothing: the payload of a rekey carrier, whose control prefix holds an offer or an answer (section 4a) | the network layer (answered with a receipt) |

`PAYLOAD_V1` (types 1–4: the same contents with no `len` and no fill) is no
longer sent. It is still read, only so that messages stored or in flight
across the update are not lost: a text waiting in the inbox. (A message in
the outbox was sent again as its stored, unpadded bytes until the switch to
version 3 gave up every outgoing message of an earlier session, section 10.) Only the
session's peer can produce one (the type byte is inside the AEAD), and it
shows the relay only that peer's own lengths. Follow-up, not done here:
remove the `PAYLOAD_V1` read once both of the Owner's devices run a build with
padding and their inboxes hold no `PAYLOAD_V1` record (since the switch to
version 3 no outbox can hold one).

Mixed versions lose texts, so both devices must update before texting
(SOURCE_VERIFIED from the source of the build before padding, `1d82c03`; not
run against a real old build). A padded text (types 5–8) sent on an
established session to a peer still on the old build is authenticated by its
ratchet, then discarded as an unknown payload and acknowledged locally, with
no receipt (`inbox.rs:472-478` there). Once that peer updates, each
retransmission is a duplicate, which `receipt_again` does not answer because
no receipt was ever committed for it (`inbox.rs:535-539` there). So that text
is never shown or receipted, and it is sent again until its sender cancels it.
The old build also drops a padded handshake (not 84 bytes) and a padded
refusal (not a well-formed envelope).

The receive check ties a plaintext's validity to the 37 clear bytes of the
envelope and to the set of sizes: a later change of either (a different outer
layer, other sizes) needs new type codes or a capability signal.

OPEN is the initiator's first message. It lets the responder send before the
initiator's first text (a responder has no sending chain until it receives).

GONE names messages of the peer's that arrived after their key was gone, so
they can never be decrypted (tracker R-21): a message that did not decrypt,
whose header names a position behind the next expected one of the
session's current receiving chain, or behind the end of one of the last
32 receiving chains the session left (`MAX_PREV_CHAINS`; one is left per
exchange, so about the last 32 exchanges; the ratchet
keeps each one's peer ratchet key and the position it ended at, the `pn`
of the header that started the next chain), with no skipped key stored for
it (evicted from the full store of 2,000, dropped by a far skip, or used).
A position at or past a left chain's end is not named: the peer sent
nothing there. Once the session has received from the peer, a message
whose header names a chain it no longer knows (neither the current one
nor a remembered one), with no key stored for its position and no far
skip needed to reach it (no more than 1,000 positions into its chain, and
a `pn` no more than 1,000 past the current chain's position), is named
too (Owner, 2026-11-20), on its second arrival: a message of the peer's
next chain decrypts, so a genuine one belongs to a chain left more than
32 exchanges ago, to a time before the session kept a history
(`RATCHET_STATE_V1`), or to another session of the peer (a restart this
device refused, a session given up, one whose first message is still on
its way), and this session cannot read it. A forged header looks the same
and is named as well; the peer
changes nothing for an id it has not pending, and a session it gave up
cannot read the GONE. A first arrival is only noted, in memory, up to 256
per session (the least recently seen dropped first; a restart forgets
them, and deleting the contact or giving the session up clears them): a
late text is sent again until it is named, while a GONE is sent until the
relay's acceptance is seen (normally once), so two devices whose sessions
diverged (a rollback, a copied store) do not name each other's GONE
messages round after round; a fault that delivers one twice draws one
GONE more. A message named stays noted, so its next arrival is named
again, as below. Not before the
session received: an initiator's ratchet knows the peer's signed prekey
as its first receiving key, and the contact's first message under a
handshake of its own (a simultaneous start) would look forgotten. The messages found are
named at the end of a round: at most one GONE per session per round, naming
up to 256, and less often than that while the peer sends nothing new; what
is not named yet is noted for the next GONE, oldest first (section 5,
"Answers to repeats"). A session given up or replaced names none of them
(with two processes on one database, see there):
one may be of the session the peer started in its place, read before that
session's first message arrived, and is read when the peer sends it again. A
GONE leaves the outbox once the relay accepted it, like
a receipt (section 5); when the peer sends a named message again after
that, a later GONE for the same ids is committed, as far apart as section 5
says. The
peer abandons each named id that is a text still pending in its outbox: it
is not sent again and its history entry shows `NotDelivered`, so the user
can send it again. A named rekey carrier is abandoned the same way
(section 4a). Any other id changes nothing. A message that only looks
late (altered so that it does not decrypt; anyone who saw its header can
make one) is named too, and changes nothing at the peer. Builds before GONE
discard it as an unknown payload.

Client message ids in the outbox: `t || app_id` (texts, app id 1–63 bytes),
`r || message_id [|| round]` (receipts; one for several messages, section 5,
has sha256(ids) in place of the id, and the first for each of them is found
under `r || message_id` too: a send-id record of the same form for each,
committed with the message, `Messenger::send_also_as`), `o || sha256(handshake)[0..8]`
(OPEN: one per session, so a session that replaces an abandoned one commits
its own; builds before this one used `o` alone), `g || sha256(ids) [|| round]`
(GONE: the round is the minute of a GONE sent again, so the same ids are
named at most once more per minute, and less often by the waits of section 5), `qo || message_id` and
`qa || message_id` (rekey offer and answer carriers, section 4a: the
carrier's own 32-byte message id, since an offer's number starts again in
each session while send records are kept per contact). `send_message`
refuses all of these.

## 4a. Renewing a session's keys (version 3)

Inside a session the ratchet renews its keys with ML-KEM-1024 as well as
X25519 (`docs/PQ-REKEY-V3-DESIGN.md`, the rekey): the session's initiator
offers a fresh ML-KEM key, the responder answers with a ciphertext, and both
mix the shared secret into the root key at a later DH ratchet step (the
design's "switch"; below, "switch" means that step). What this
achieves and what it rests on is in the design and the tracker (R-41); this
section is how the network layer moves it (`network/rekey.rs`).

- **When.** Once per round, after the round's messages were processed and
  before the outbox is published (`NetworkMessenger::rekey_pass`, called from
  `network.rs`), each session is asked what its state calls for: an answer
  if one is owed, an offer if one is due. An offer is due on a session that
  has received from the contact and holds no answered secret not yet mixed
  in, once 50 ratchet messages were sent or received since the last switch,
  or once 7 days lie between now and the last offer (or the session's start)
  in either direction of this device's clock with at least one message since
  the switch. An offer still unanswered is made again after 24 hours, in
  either direction, but not in a round that did not read its mailbox to the
  end, since its answer may be in the part not read
  (`core_crypto::ratchet::rekey`: `REKEY_AFTER_MESSAGES`, `REKEY_AFTER_SECS`,
  `REOFFER_AFTER_SECS`). Nothing the user does makes one.
- **The carrier.** An offer or an answer travels in a message of its own: the
  ratchet writes it in the control prefix and the payload is REKEY (section
  4). Every carrier is 2,048 bytes. It is an ordinary durable message:
  committed in the transaction of the state change it carries, retransmitted
  with the usual waits, recognised as a duplicate by its id, answered with a
  receipt (repeated ones as for a text, section 5) and gone from
  the outbox on that receipt.
- **At most one carrier of a kind per session.** Committing a new offer gives
  up the carrier of the earlier one, and the same for answers
  (`Messenger::send_carrier`), so a contact that never acknowledges cannot
  fill the outbox.
- **A carrier the state no longer needs leaves the outbox**, receipt or not:
  an offer's once no offer is outstanding (its answer was accepted), an
  answer's once this responder holds no pending secret (the switch
  happened). A restart by the contact gives up a pending carrier with the
  session.
- **GONE abandons a named carrier** as it abandons a text: its key is gone at
  the contact, so it would be sent until it is replaced. An abandoned offer
  stays outstanding in the state and is made again after a day; after an
  abandoned answer the responder keeps its secret, which the answer to the
  next offer replaces.
- **Never before the session received.** No offer is due and no answer owed
  on a session that has not received from the contact, so no carrier is made
  on one, and never on a session the version floor holds back.
- A REKEY payload that arrives without a control block is answered with a
  receipt and changes nothing.
- **An answer waits for the room for answers** to the contact (section 5;
  tracker R-97), since the contact decides how many offers it makes. Until
  then it stays owed in the state, a newer offer in place of an older one.
  With the usual room it is made in the round that read the offer.
- **The overdue note.** The initiator's conversation shows the note "the
  keys of this chat have not been renewed for a while: if this note stays,
  reset the secure session" (`NOTE_REKEY_OVERDUE`; design section 8.5) in
  two cases. By the count: three or more offers in a row stayed without an
  accepted answer and the contact was heard from after the last of them
  (`REKEY_OVERDUE_OFFERS`). By the clock: an offer was due for a day and not
  made, and the contact was heard from since the last one
  (`REKEY_STALLED_AFTER_SECS`), two days after an offer that is out or eight
  days after the last one or the session's start. The second case is a relay
  that breaks every round, or answers so slowly that none reads its mailbox
  to the end: offers are then not made, and there is nothing to count. Each
  `sync_conversations` round sets the note from the session's state (a plain
  `sync` sets none), for the count also from the state just before
  the round made the offer again, since a new offer forgets that the contact
  was heard: so a phone that syncs once a day shows it too (tracker R-49).
  Set by the count, it stays until an answer is accepted or the session is
  another (or another note is written over it, until the contact is heard
  again). By the clock it is set only in a round that accepted a new message
  (of any contact), since a phone without a network, or whose relay fails,
  makes no offers either, and it stays until
  the offer is made or answered; the offer drops it as it is made, in a plain
  `sync` too, so it is not later taken for one set by the count (tracker
  R-96). Only the initiator can know, so the
  responder shows nothing. Whoever can drop or delay messages (the relay
  first of all) can cause it, and so can a contact offline for two days,
  until its answer arrives. Not flagged: a relay that also holds back all
  the contact's messages (it looks like a contact that is offline), and one
  that passes an offer and its answer and then drops all this device sends
  (its own texts then stay undelivered). The remedy is the user's reset
  (section 10).
- **What the relay sees.** A carrier is 2,048 bytes, the size of a text of
  904 to 1,927 bytes, so its size alone does not tell it from such a text.
  Its timing can: carriers follow the 50-message and 7-day schedule and the
  daily re-offer, and usually leave in the round that made them (a later
  one when its budget runs out or the relay refuses to store it, as for a
  receipt, section 3; INFERRED; not measured).


## 5. Acknowledgements

| level | means | evidence |
|---|---|---|
| transport acceptance | the relay stored the envelope | relay SEND answer; unauthenticated |
| durable receipt and cryptographic acceptance | the recipient's ratchet authenticated the message and committed it to its inbox | these happen in one S2-B2 transaction, so one receipt covers both |
| application processing | the recipient's application called `mark_read` | **not transmitted** in this version |

- A text leaves the sender's outbox (`acknowledge_outgoing`) only on a RECEIPT
  from the recipient: a ratchet message of that session naming the exact
  message id. A forged receipt does not decrypt; a receipt from another
  session names ids that session never sent and confirms nothing; a replayed
  receipt is a duplicate and changes nothing.
- The recipient commits the receipt at the end of the round that accepted the
  text, one for all the texts, OPENs and rekey carriers of the contact that
  have none, up to 256 in one (`NetworkMessenger::commit_receipts`). Until
  its receipt is committed a message stays in the inbox (a text also once the
  history has it), so a crash, or a round that fails, loses no receipt: the
  next round finds the message there and commits the receipt before it
  connects.
  A text read with a far skip (section 3) is deleted from the relay by the
  message pass while only this process's memory holds it; the far pass, after
  that DELETE, accepts it. A process stopped in between has accepted nothing
  and committed no receipt; that copy is lost, and the sender, still without
  a receipt, sends the text again (section 7).
- Receipts are not acknowledged: a receipt leaves the outbox once the relay
  accepted it; so does a GONE message (section 4). If it is lost, the sender
  sends the text again; the recipient receives a duplicate and commits a new
  receipt (next item; a message it can no longer
  read draws a new GONE the same way, section 4). Only a message that was answered when first accepted (a text,
  OPEN or a rekey carrier) is answered again; a duplicate of a receipt, or of a payload this
  build does not know, is not answered.
- **The room for answers** (tracker R-97, R-98; `NetworkMessenger::answer_room`,
  `commit_receipts`, `room_to_start`). Every receipt, GONE and rekey answer is an envelope
  that counts for this device under the relay's cap for one sender, up to two
  days after the contact deleted it (section 3, Retention), and the contact
  decides how many it draws. So each contact has a room for them, counted as
  the relay counts (the envelope and 2,432 bytes more): it grows by 4 MiB in
  48 hours (a sixteenth of the default cap), evenly, and at most 512 KiB are
  saved up, about 195 receipts of one message each; in a new process it
  starts at 64 KiB, about 24. One room covers receipts, answers to repeats,
  answers to rekey offers and the sessions this device starts with the
  contact (below). While there is room a receipt goes in the
  round its message arrived in. When there is none, what is owed waits in the
  inbox, and one receipt names all of it once the room has grown: about 2
  minutes for up to 4 messages, 7 for up to 252. The sender shows its texts
  as sent, not delivered, meanwhile, and sends them again, which draws
  nothing. A receipt that names 256 messages, all it can, goes without room
  and takes none: its messages cost the contact 36 times as much of its own
  cap. OPENs and rekey carriers are named before texts, the room of an answer
  to an offer is left for it, no answer to a repeat goes while a first
  receipt waits, and such answers always leave the room of six first receipts
  (`ANSWER_ROOM_FOR_RECEIPTS`): whoever writes the mailbox can repeat old
  messages, and would otherwise keep the room empty when a new one comes. So
  one contact draws at most 4.5 MiB from the room in two days, 64 KiB more
  for each new process.
  A session this device starts counts its handshake and its OPEN, 7,168
  bytes: a contact can refuse every handshake, and each refusal starts the
  next session (section 6). So this layer starts one, for whatever reason (a
  refusal, a withdrawal, a reset, a queued text), only while the room allows
  it: nine at once in a new process, up to 73 of a full room, then one in
  about 5 minutes. Without room a refused session is given up all the same,
  the request to start again is kept in the store, texts not yet committed
  stay queued, and a later `sync_conversations` round starts the session.
  Receipts and starts share the room, so each can make the other wait. (The
  exported `start_session` takes nothing from the room and does not ask for
  it; the app does not call it.)
  What it can draw beside the room, at a bounded pace, in two days: receipts
  for 256 messages, a 36th of its own cap (1.8 MiB); this device's own rekey
  offers, if this device started the session, one after 50 messages and only
  if the one before was answered (2.1 MiB if the contact spends its whole cap
  on it); this device's refusals, one in 10 minutes (0.7 MiB, more with each
  new process). That is about 9 MiB, a seventh of the default cap.
  Limits:
  - The room is in memory. A phone that starts the process often gives a
    contact more; one that starts it for a chat shows "delivered" late after
    about 24 rounds with something to receipt.
  - It grows by this device's clock, so also while the phone sleeps. A
    clock set forward gives a contact at most the 512 KiB that may be saved,
    each time it is; one set back gives nothing.
  - An answer to a repeat waits for more room than a first receipt, since it
    leaves theirs: about 13 minutes from an empty room if the contact sends
    nothing new, longer while new texts use the room as fast as it grows. So
    a sender whose receipts were lost can wait beyond what "Answers to
    repeats", below, says.
  - It is per contact, so contacts together draw as many times as much; and
    it is a share of the default cap, more on a relay whose operator lowered
    that one.
  - A user who resets the session many times in a row (nine in a new
    process) waits a few minutes for the next one to start, as after so many
    refusals: whose request it was is not told apart, or a contact's
    withdrawal, which asks for a start as a reset does, would go around the
    room.
  - A receipt withheld when the contact replaces the session goes on the new
    one, where the contact has given its text up (`NotDelivered`) though it
    arrived; before, only a crash between two commits did that.
- **Answers to repeats** (tracker R-37; `NetworkMessenger::commit_answers`).
  Each such answer is a new ratchet message and a send-id record that is
  never deleted, and whoever writes the mailbox (on V2 the relay's operator
  or the contact itself) can make messages arrive again without end. An
  answer also leaves the outbox once the relay accepted it, so a relay that
  drops the answers opens a gap in this device's sending chain, one position
  each; past `MAX_FAR_SKIP` (100,000) the contact reads nothing more of that
  chain until a reset. So per session, for receipts and for GONE messages
  each, the first answer goes at the end of the round and the next ones wait
  1, 2, 4, 8, 16 and 32 minutes and then 60 (`ANSWER_CAP_MINUTES`) after the
  one before. One answer names up to 256 messages. Those found while a wait
  runs are noted, up to 1,024 per session and kind (`NOTED_PER_SESSION`; more
  are dropped and found again when they arrive again), and the next answers
  name the oldest first, whether or not they arrive again. Something new
  from the contact (a text, an OPEN or a rekey carrier) starts the waits
  again at one minute; a receipt or a GONE does not, since two devices whose
  old messages a relay repeats would otherwise keep each other answering
  every minute. A clock set back to before the last answer ends the wait.
  The answers never stop for good: a sender whose receipts were lost is told
  within about an hour in the worst case, plus the time to the next round,
  and an hour more for each further 256 messages noted before its own; if
  1,024 are noted, after its next repeat that finds room. The notes belong to
  one session: they are dropped when it is gone or replaced, also by another
  process on the same database (unless that happens between a message's read
  and the answers of the same round). Limits: a
  relay that lets through one new message of the contact at a time draws one
  more answer of each kind for each; the waits and the notes are in memory,
  so a new process answers at once and begins again. A round that fails
  before it comes to its answers (section 7) notes nothing. If the store
  cannot be read as they are noted, it is not known which session they are
  of: they go under the session of the notes of that kind still held (or just
  answered in the round before); without any, only the messages to receipt
  again are kept.
- A missing receipt is never read as non-delivery; the text stays pending.
  The recipient can end it only with a GONE message naming its id
  (section 4), which abandons it (`NotDelivered`).
- Neither `acknowledge_outgoing` nor `abandon_outgoing` is exported through
  UniFFI: only this layer takes a text out of the outbox, on a receipt, or
  in `resolve_session_conflict`, on a GONE message naming it (abandoned),
  or when the user deletes the contact
  (`delete_contact`), which marks it abandoned, or for a history entry the
  user cancelled (`cancel_text`, section 10), which is abandoned too, or
  for a message whose envelope is longer than the relay stores (section 7),
  abandoned unsent, or for a rekey carrier that a newer one replaces, that
  the session's state no longer needs, or that a GONE message names
  (section 4a).
- The history never reads a text missing from the outbox as delivered by
  itself. It reads the durable send record (`Messenger::prior_send`, keyed
  by the peer): acknowledged is `Delivered`, abandoned is `NotDelivered`,
  and any other answer, including a record of another message, changes
  nothing. Abandoning rewrites that record in the transaction that empties
  the outbox, and the record and the outbox are read in one transaction
  (also inside `send`), so even another connection's abandonment is never
  read halfway as an acknowledgement. A text committed while
  `resolve_session_conflict` runs (after its NotDelivered pass) still ends
  `NotDelivered`.
- The exported raw `send_message` refuses the client ids this layer sends
  under (starting with `t`, `r`, `g` or `q`, or `o` alone or followed by 8
  bytes). `send_text` and
  `chat_send` share the text id space (`t` + app id) and exclude each other
  per app id and peer: `send_text` records a claim (`chat-r:`), `chat_send`
  an entry (`chat-o:`), each in an IMMEDIATE transaction that checks for the
  other's record first; `chat_send` also refuses an app id with a text
  already committed and no entry (sent before claims existed). The ids
  themselves and every stored record are unchanged: no migration. Nor is
  anything repaired: an entry already shown `Delivered` by the old rule
  stays so, and an entry a build without claims linked to a `send_text`
  message keeps following that message.

## 6. State machines

Outgoing text: `committed (outbox)` → `published (relay accepted; in memory,
repeated after a restart)` → `delivered (receipt; outbox record deleted,
send-id kept)` or `abandoned (abandon_outgoing: a conflict resolution, a
GONE message from the peer, a deleted contact, a cancel by the user, or an
envelope longer than the relay stores)`.
Repeating `send_text` with the same app id never encrypts again (S2-B2).

Incoming envelope: fetched → `accepted (inbox committed)` → deleted from the
relay → `receipt committed` (at the round's end, or later without room for
it, section 5) → `mark_read (seen)`; it is shown from its acceptance on. A message whose session
does not exist yet, from a contact this device holds no session with, stays
on the relay until its handshake arrives; it is not
copied, acknowledged or counted as delivered meanwhile, and it does not hide
the envelopes behind it (section 3, reading a mailbox). A message
that does not decrypt, is malformed or comes from an unknown sender is
deleted from the relay and changes nothing; one whose key is gone (on
the current receiving chain or one of the last 32 left; on an older one,
when it arrives again) is also named to the peer in a GONE message
(section 4). A message far ahead in its chain is deleted from
the relay too; once the wait of section 3 is over, the first one of its
session in the pass is also held in memory and tried with a far skip at
the end of the pass.

Handshake: retransmitted by the initiator until the session has received a
message from the peer (its receipt of OPEN). The responder records it as
provisional (a repeat changes nothing; a different handshake for that contact
replaces it, since neither has authority) and creates the session when the
first message authenticates under it. A handshake from a peer it already has
a session with is recorded beside that session (S2-B2 section 4c), under the
same rules and with no more authority: beside an unconfirmed start of this
device's own it raises nothing by itself (section 10, "Conflict"); beside an
established session it may be the peer's restart (section 10, "Reset"). One
this device cannot answer is refused (section 6), except, beside an
established session, a late copy of the handshake that session came from,
which is dropped. No session is replaced automatically: not on
timeouts, not when a peer is offline, not on a handshake alone. A session
is replaced only when the peer's first message under a handshake recorded
beside it authenticates there (option B), which needs the peer's identity
secret or a signed-prekey secret this device still holds (section 8,
"Protection of an established session"), or by the user (`reset_session`, `resolve_session_conflict`,
`delete_contact`). The one
exception is a responder session an earlier build stored on receipt of a
handshake and nothing has happened to since (S2-B2 section 4b): the network
layer only checks that shape, read-only, and passes the handshake to
`establish_session_responder`, which alone decides whether to retire it. A
refusal there is a drop, as for any existing session.

A message with no session yet either creates it (it authenticates under the
recorded handshake), is deleted (it does not), or waits on the relay (no
handshake recorded). If the prekeys the recorded handshake names rotated or
were consumed by another contact's first message since, the message is
deleted and the round reports the refusal.

A refused handshake leaves nothing stored for the user (tracker R-61; Owner
decision 2026-12-15), here and where a handshake itself is refused
(**Refusals**, below): the checks that refuse it authenticate nothing,
and its bytes are public, so whoever can write to the mailbox in the
contact's name (on a V2 relay its operator, on a V1 relay anyone) can make
one that is refused. (With two instances on one database a genuine first
message can authenticate and still be refused here, section 7; nothing is
stored then either.) The round lists `handshake refused: …` among its
errors, which are not kept, except in two cases that need nothing from
this user: a handshake dropped beside an earlier build's unconfirmed
session, and one refused beside an established session (`record_restart`);
those are only counted as dropped. A "could not be accepted" flag stored
by an earlier build is still shown until a round runs while a session with
the contact exists, a reset, deleting the contact, or the switch to
version 3 (on a store that has not switched yet).

**Signed prekey (tracker R-6).** At the start of every round, before the
bundle is published and before anything is read from the mailbox, the
device rotates its signed prekey when that is due
(`ArciumCore::maintain_prekeys`):
- 7 days (`SIGNED_PREKEY_PERIOD_SECS`) or more after the relay first
  accepted it, by this device's clock and in either direction: the old one
  stays as the previous key for one more period, so a handshake built from
  a bundle fetched before the rotation is still answered;
- after the one-time prekey changed since it was made: no previous key is
  kept, since every bundle naming it named a one-time prekey that is gone;
- early, once first messages of one contact that failed to authenticate
  reached the bound of 8 under the current or the previous key
  (`FAILED_FIRST_BOUND`, `failed_first.rs`; `docs/PQ-HANDSHAKE-V2-DESIGN.md`
  section 6, N2): no previous key is kept, and there is at most one such
  rotation per 7 days, in either direction of this device's clock. From the
  bound until the key is replaced, that contact's handshakes naming it are
  refused as stale (reason 3) and its first messages under it are refused
  untried. Whoever can store envelopes naming a pinned contact (section 3)
  can drive the count: a denial of service for the contacts it names, and
  one rotation more per period, after which a handshake of any contact made
  from the replaced bundle is refused once and made again
  (`tests::failed_first`).

A key the relay never accepted does not age: the round records the relay's
acceptance after its PUT (`note_prekeys_published`), and a round whose PUT
or record fails ends before the mailbox. A handshake is answered under the
current signed prekey, or under the previous one only together with the
one-time prekey it was published with; every write that replaces the
one-time prekey drops the previous key in the same write. A handshake that
names neither is refused as stale (reason 3).

**Refusals.** When a handshake can never be answered (the prekeys it names
were consumed or rotated, and no session holds it), the responder says so.
Typical case: two contacts write to a device for the first time while it is
offline; both handshakes name the one one-time prekey its bundle carried, and
only the first can be accepted.

- When the responder refuses a handshake from a pinned contact with no
  session holding it, with `OneTimePrekeyUnavailable`, `OneTimePrekeyRequired` or
  `StaleSignedPrekey`, it sends `HANDSHAKE_REFUSAL_V1`. The same holds for
  a handshake that arrives beside this device's own unconfirmed session and
  cannot be answered (section 10, "Conflict"), and for one beside an
  established session, except a late copy of the handshake that session
  came from (section 10, "Reset"):

  ```text
   0  32  refuser_identity_dh_pk
  32  32  initiator_identity_dh_pk
  64  32  sha256(INITIATOR_HANDSHAKE_V3 bytes); for reason 4, sha256 of the
          whole handshake envelope body (bytes 37.. of the envelope, fill included)
  96   1  reason   1 one-time prekey unavailable, 2 required, 3 stale signed prekey,
                   4 unsupported version or suite (5: not a refusal, the
                   withdrawal notice below)
  97  32  tag
  ```

  The tag (`core_crypto::refusal_mac`) is a MAC over bytes 0..97, keyed by
  HKDF-SHA256 over the X25519 of the two identity keys, with info
  `"arcium/handshake-refusal-mac/v1" || refuser_pk || initiator_pk`. Only the
  two parties can make or check it, and the key for "A refuses B" differs from
  the one for "B refuses A". It is a MAC and not a signature on purpose: a
  handshake is not signed, so anyone who knows both keys can elicit a refusal
  with a forged handshake naming a contact. The initiator could have made the
  same bytes alone, so a refusal proves nothing to a third party about whom
  the refuser has pinned. An all-zero DH output (a low-order key) gives no
  tag and is never accepted. The price of a MAC: whoever holds the
  initiator's own identity secret can also make a refusal it accepts (section
  8).

  A refusal is sent at most once per contact per 10 minutes, in memory (a
  restart may send one more, and so may a lost answer to a SEND the relay did
  carry out; a second copy names a handshake that is gone by then and is
  dropped). That limit also covers a refused handshake the initiator keeps
  retransmitting: it is refused again once 10 minutes have passed since the
  last refusal to that contact, so a refusal the relay lost after storing it
  (a relay restart without `--db`, a DELETE by the operator, or by anyone on
  V1) is replaced. A first
  message refused for its prekeys sends none; the initiator's next
  retransmission of the handshake is refused and answered. A refusal the relay
  does not store (the initiator's mailbox is full), and one whose SEND loses
  the connection, stays queued for the next round, within the same process,
  as does one the round's budget leaves unsent; the wait after a relay
  refusal is that of section 7. A relay refusal does not end the round.
- **Reason 4, unsupported version.** A handshake envelope from a pinned
  contact whose version or suite this build does not support (section 3) is
  refused with reason 4 through the same queue, so the same limit applies
  (one refusal per contact per 10 minutes, one queued per contact or
  handshake), and deleted. The refusal names the handshake by the sha256 of
  its whole envelope body as received, since this build cannot parse it; it
  carries nothing about this device's own version or build. When a refusal
  is queued (not for a handshake the limit leaves unanswered, so a flood
  writes nothing), the contact's conversation gets the note "this contact
  uses a newer version of the app: update this app to talk to them", or for
  an earlier version (1 or 2) "this contact uses an older version of the
  app: they have to update it before you can talk to them" (`version_note`;
  the
  app heads a note "Messages are queued:" only while an own text is queued,
  so this one usually stands alone); notes are cleared where they always are,
  so it does not stay while a session with the contact exists. So the note
  can lag: a genuine handshake of a later version sets none while the
  contact's refusal slot is taken (a refusal of any reason in the last 10
  minutes, or one still queued), and the note appears only when that
  handshake is retransmitted after the interval. A stranger's such
  handshake is deleted unanswered and sets no note, as any envelope from a
  stranger.
- The initiator acts on a refusal only if its tag checks for the sender's
  pinned identity key and ours, it names those two keys, and it names the
  handshake of our own session with the sender, on which nothing was received
  yet. Anything else is dropped and changes nothing (a forged, foreign,
  replayed or late refusal). For reason 4 the hash it compares is that of its
  handshake's whole envelope body as this build sends it
  (`wire::padded_handshake_body`), for reasons 1 to 3 that of the bare
  handshake (1,652 bytes; 84 before version 2), as before. Reason 0 and reasons above 5 are dropped;
  reason 5 is the withdrawal notice below, and only that.
- Acting on it, the initiator gives its session up as
  `resolve_session_conflict` does: committed texts `NotDelivered`, then
  abandoned, then the session removed (S2-B2 section 6a). It clears a
  conflict flag for that contact (a genuine conflict comes back under the
  new session once the contact's first message authenticates beside it) and
  starts a new session from the contact's current bundle at once, or, if the
  round's budget is spent (section 7) or the room for answers to the contact
  does not allow a start (section 5; tracker R-98), ends any wait for the contact's
  session and leaves the start to a later round: each round then tries it
  until the contact holds a session, also with no text queued. Texts still queued go out in the new one; texts marked
  `NotDelivered` are not sent again (the user can send them again). If a
  new session tried at once cannot start (no bundle, no relay, a crash), the next
  queued text starts it. Each step repeats safely after a crash: the refusal
  stays on the relay until the round deletes it, and once the dead session is
  gone it no longer matches. Reason 4 is acted on the same way, one restart
  per accepted refusal. If the contact's current bundle is then of a version
  or suite this build does not support, no session starts and the contact's
  conversation gets the note "this contact uses a newer version of the app:
  update this app to write to them" (for an earlier version, "this contact
  uses an older version of the app: they have to update it before you can
  write to them"); queued texts stay `Queued`. A round that
  finds such a bundle when it would start a session does the same.
- Compatibility of reason 4: a build without it drops a refusal of reason 4
  as one of unknown reason (its `HandshakeRefusal::open` accepts 1 to 3), so
  that build's initiator keeps retransmitting as before; a build with it
  treats reasons 1 to 3 exactly as before. No two builds need to update
  together. A build without this change still sends no answer to a
  handshake of another version: one of another length or fill it deletes as
  malformed; one of 84 bytes filled with zeros to 256 whose bytes 4..36 are
  not the sender, or that arrives while it holds a session with the sender,
  it drops; otherwise it refuses it as `UnsupportedProtocolVersion`, sets
  its "could not be accepted" flag and deletes it, since its
  `RefusalReason::of` maps that error to no refusal (INFERRED from the
  source at `ca58332`; not run against an old build).
- A genuine refusal is final (except reason 4: the refused handshake
  becomes answerable once the refuser updates, and the initiator restarts
  on it all the same): the responder sends it only where the
  handshake cannot become answerable later (a consumed one-time prekey is
  never reissued; a handshake is refused as stale only when it names
  neither signed prekey held, a previous key never becomes current again,
  and new keys are random). The responder's bundle is published at the
  start of every round, after the round's rotation and before handshakes
  are processed, so the bundle the initiator fetches after a refusal
  usually names the current prekeys. Not always: refusals are sent after the
  round's messages, and one of them (another first message, or a
  confirmation of an own session) can change the one-time prekey again;
  the initiator is then refused again, no sooner than the refusal interval
  allows, and the texts it committed to each refused start read
  `NotDelivered`. Only messages that authenticate as pinned contacts change
  the prekey, so with an honest relay this ends when they stop; a relay
  that keeps serving an old bundle can repeat it, as for first contact.

**Withdrawal notice (reason 5).** Not a refusal: the notice of option D1 of
`docs/PRE-CONFIRMATION-DESIGN.md`, which ends the dead end of a resolved
conflict (section 10, "Conflict"; section 8).

- When the user resolves a conflict, the device gives up its own
  unconfirmed session. The contact may meanwhile have given its own session
  up (a reset) and accepted this device's handshake, still on the relay;
  it would then keep a session this device no longer has, while this
  device waits for one from it. So before the session is removed the
  device records a withdrawal owed to the contact, in the transaction that
  sets the wait: the handshake identity of the given-up session's
  handshake (`chat::withdrawal_key`, namespace `withdraw:`, 32 bytes,
  local; a record of another length or that cannot be decrypted counts as
  none). It sends `HANDSHAKE_REFUSAL_V1` in a kind-3 envelope, of the same
  length and padding as a refusal:

  ```text
   0  32  sender_identity_dh_pk     (the device that gave its session up)
  32  32  receiver_identity_dh_pk   (the contact)
  64  32  handshake_identity(INITIATOR_HANDSHAKE_V3 bytes) of the given-up
          session: the value a responder records for the session it made
          from that handshake (`hsacc:`)
  96   1  5
  97  32  tag
  ```

  The tag is the refusal tag above with the sender in the refuser's place,
  so the key is the one of a refusal by this device of a handshake of the
  contact; no new key or label. Only the reason byte, under the tag, tells
  a notice from a refusal, and a notice names its handshake by another
  hash than a refusal does. Returned to its sender, a notice fails: its
  fields name the sender and the receiver, which `open` checks against the
  pinned key and its own, and the HKDF info orders them. A symbolic model
  of the notice and the refusal, with controls that fail when the roles or
  the reason byte are left out of the tag, is in
  `docs/withdrawal-notice-proverif/`.
- Every round, before it reads the mailbox, the device sends the notice
  to each contact it owes one, whose session it waits for
  (`AwaitingPeerSession`) and holds no session with, on the
  retransmission schedule (`retransmit_after_ms`, doubling with each send,
  at most 5 minutes; in memory, keyed by the handshake identity, so a
  restart sends it at once), not on the refusal interval. Before the
  mailbox, because the round may then accept a session the contact has
  already given up (a late copy of its handshake), after which it holds a
  session and sends no notice, while the contact may still hold the
  session the notice names. A relay refusal and a broken connection are
  handled as for any envelope; the record stays. A notice is the same bytes each time, so the relay keeps
  one copy of it. The record is deleted once this device holds a session
  the contact authenticated a message on (the contact's session accepted
  here, or a later session of this device the contact confirmed), and
  with the contact. A reset ends the wait, and the notice with it: the new
  session's handshake replaces the session the contact holds (section 10,
  "Reset"; not within ten minutes of an earlier restart or withdrawal), while a notice the contact read first would make it start a
  session of its own beside that one, a conflict to resolve again; the
  record stays until this device holds a session the contact
  authenticated a message on. While the device waits, it sends the notice
  on that schedule for as long as it waits: soon after the first send,
  then after waits that double with each send up to 5 minutes (from then
  on at most once per 5 minutes), and at once again after each restart of
  the app; also when the contact holds no session or no longer has this
  device as a contact. A meta record of the contact that cannot be read
  counts as no wait (the round then still reads the mailbox).
- The receiver acts on a notice only if its tag checks as a refusal's
  does, and its session with the sender is a responder session (it holds
  no handshake of its own) made from exactly the handshake the notice
  names. Then it gives that session up as `reset_session` does: texts
  committed to it `NotDelivered`, then abandoned, then the session
  removed, with the request to start again and `peer_reset` ("the contact
  started the session again") written in the transaction that removes it.
  The conversation pass of the same `sync_conversations`, after the fetch,
  then starts a new session, as after a reset (within the room for answers,
  section 5, and the round's budget,
  section 7; otherwise a later round starts it); the sender, waiting for the
  contact's session, accepts it. Anything else is dropped and
  changes nothing: a notice that arrives before the receiver holds that
  session (the sender sends it again), a replayed or late one (the session
  is gone, replaced, or the receiver's own), one naming another handshake,
  and a forged one. Each step repeats safely after a crash: the notice
  stays on the relay until the round deletes it, and once the session is
  gone it names nothing.
- Compatibility: a build without the notice drops reason 5 as unknown (its
  `HandshakeRefusal::open` accepts 1 to 4), so the dead end stays as
  before, and a reset on either device ends it. Sending to such a build
  costs one 256-byte envelope per retransmission while the sender waits
  for its session. A build with the notice treats reasons 1 to 4 exactly
  as before. No version number changes.

## 7. Failure handling

Time bounds (`relay::client::REQUEST_DEADLINE`, `network::ROUND_BUDGET`,
`network::RETRANSMIT_CAP`):

For a relay at an onion address, the request bound is 60 s and opening a
connection may take 60 s, plus up to 120 s for Tor's first start (section 3a).

- **One request: 30 s.** Every read, write and flush on the connection waits
  at most `timeout_ms`, and the request as a whole (writing it, reading the
  whole answer) at most 30 s; past that it fails as a lost connection. A relay
  that trickles bytes cannot hold a round open. A page (at most one 1 MiB
  frame) therefore needs a link of about 35 KiB/s to arrive; on a slower link
  a full page of large envelopes cannot be read (no adaptive paging).
- **One round: 120 s of relay requests**, counted from when the round's
  connection is open (and authenticated, on V2). The budget is checked before every
  page of a pass after its first, and before every send. When it runs out,
  the pass stops after the page in hand, or within it once the page has been
  worked on for 10 s past the budget (`PAGE_GRACE`, counted from when the
  page was read; at least one envelope is processed), deletes what it
  processed, and the
  round's report carries the line `round budget exhausted: the rest follows
  in the next round`. That line is not a network error (it does not start
  with `network:`): the relay was reached, and the application neither shows
  the link as offline nor slows its rounds down for it. Nothing processed is
  lost or processed again. The next round continues after the last sequence
  number each pass reached (section 3), so a mailbox larger than one round
  can read is worked through over several rounds; once both passes reach the
  end, rounds start from the beginning again. A round that ran out ends
  within the budget plus a few request deadlines (the request in flight, each
  pass's first page and deletion) and the 10 s a page gets in each pass, plus
  the work on local state after the passes, which is not bounded by time. One
  envelope is never interrupted.
- **One conversation round: the same 120 s as a whole** (tracker R-67). A
  `sync_conversations` round has one budget: that of its first `sync`,
  counted from when that `sync`'s connection is open, or from the round's
  start if it opened none. After the first `sync`, the budget is checked
  before every relay request the round would start for a contact (a
  session's start, the switch wait's bundle fetch, section 10) and before the
  second `sync`, whose own budget ends with the round's. Once it has run
  out, no such request starts: a contact not reached keeps its queued texts
  and its flags and is tried again in a later round whose first `sync`
  leaves budget, a text committed in this round is sent by a later round's
  `sync`, and the report carries the budget line above once. The round's
  work on local state goes on for every contact. So the conversation pass's
  starts and fetches no longer lengthen a round by the number of contacts:
  one that ran out ends within the first `sync`'s bound, plus the one contact
  request in flight with its connection, plus, if the second `sync` started
  before the budget ran out, that `sync`'s connection and the few request
  deadlines a cut round takes. Before, each contact that needed a session
  could add a connection and its request deadlines of its own. A start
  that a refusal causes inside a `sync` (`restart_after_refusal`, section 6)
  is checked against that `sync`'s budget: past it the refused session is
  still given up, no connection is opened, and the start is left to the
  conversation pass of a later round, also with no text queued
  (`FLAG_RESTART`). One limit
  remains: a first `sync` that uses the whole budget in every round (a
  long backlog, a slow link, or a mailbox kept full, section 8) holds back
  those starts and fetches for as long as it does: they are delayed, not
  lost.
- **Retransmission: 5 s, doubling, at most 5 minutes apart.** Each message or
  handshake waits `retransmit_after_ms` after its first send and twice as
  long after each further one, up to 5 minutes: at most 9 sends in 10
  minutes instead of about 120. Kept in memory: after a restart everything
  pending is sent once more and the waits start again. This spaces the
  sends only; what is sent, and when a text leaves the outbox, is unchanged.
- **What a round sends before it reads.** A round publishes twice
  (`sync_round`: `publish_pending`, the two passes, `publish_pending`).
  Before it reads the mailbox it sends only what the relay has not accepted
  in this process's lifetime (`Publish::New`): a new text, receipt or
  carrier, a new session's handshake and its OPEN. After the read it sends
  everything due (`Publish::Due`), repeats included, a session's handshake
  as its messages. So a text whose receipt already waits in the mailbox is
  read as delivered before anything could send it again: one text and one
  receipt reach the relay, and the contact sees no duplicate
  (`tests::resend_cost::a_delivered_text_is_not_sent_again_once_its_receipt_waits`,
  `a_text_costs_the_same_with_a_wait_shorter_than_the_pause`; a dialogue of
  20 texts each way whose every round finds the last text's wait over
  stores the least, one envelope per text and per rekey carrier and one
  receipt per round that read any, `a_dialogue_with_every_round_past_the_wait_stores_each_message_once`).
  Before this order, the first publishing also sent repeats: such a text
  was stored again, read as a duplicate and answered with a second receipt,
  and the same dialogue stored every message twice.
  - What was never sent still goes before the read, so a round whose read
    fails or is cut short by its budget has sent it (all of it, unless the
    budget ran out in that first publishing: "The contacts take turns",
    below)
    (`tests::round_order::a_repeat_goes_when_every_round_fails_at_its_read`,
    `a_handshake_and_its_open_go_together_before_and_after_the_read`).
    After a restart nothing counts as sent (the record is in memory), and
    the first round sends everything pending before it reads
    (`after_a_restart_the_first_round_sends_what_is_pending_before_the_read`).
  - A round that began its first publishing and then did not finish its
    last one (its budget ran out, or an error ended it anywhere in between:
    a send of the first publishing, the withdrawals, the read) may have
    left a repeat unsent. The round sets `repeats_owed` (in memory) as it
    begins that first publishing, and only a round that runs to its end
    within its budget clears it; while it is set, the next round sends
    what is due again before it reads, as every round did before. So
    rounds that all end that way, a mailbox kept full by whoever can write
    to it included, do not hold a repeat back; they only bring back, for
    those rounds, the cost of the earlier order
    (`a_repeat_goes_when_every_round_fails_at_its_first_send`,
    `a_repeat_goes_when_every_round_fails_at_its_read`,
    `a_repeat_goes_when_the_budget_cuts_every_round_short`). A round that
    ends before its first publishing (no connection, the bundle's
    publication) sent nothing, as before this order, and changes nothing
    here.
  - **The contacts take turns.** A publishing takes the contacts in one
    order. One that ends early (its budget ran out, or an error ended it)
    has the next one start at the contact it ended at; but if it had started
    with that contact, at the one after it. One that reaches its end has the
    next start at the first contact, as every publishing did before (`turn`,
    in memory). So a contact that is away with more texts waiting than a
    round's budget sends ends at most two publishings (reached late in one,
    starting the next) before the contacts after it have their turn, several
    such contacts two each; and a contact reached with little time left is
    not passed over. Before this, a round after one cut short started at the
    first contact again, repeats included: such a queue delayed new texts,
    receipts and repeats for the contacts after it, and one that takes
    longer to send than its repeats wait (at most 5 minutes) held them back
    for as long as it lasted
    (`tests::publish_turns::a_new_text_is_not_held_back_by_another_contacts_repeats`,
    `a_receipt_is_not_held_back_by_another_contacts_repeats`,
    `a_repeat_is_not_held_back_by_another_contacts_repeats`,
    `what_was_never_sent_takes_turns_too`,
    `a_cut_at_the_contact_that_started_passes_the_turn_on`,
    `a_cut_at_a_contact_reached_later_gives_it_the_next_start`,
    `an_error_among_one_contacts_messages_passes_the_turn_on`). What one
    contact is sent, and in which order, is unchanged. Not changed either:
    such a contact's texts are still sent again and again while it is away,
    and a round they fill still sends no withdrawal and no refusal, reads
    one page of the mailbox in each pass, and starts no session
    (`sync_conversations`, "a first `sync` that uses the whole budget"
    above).
  - The waits between repeats are unchanged, and so is when a text leaves
    the outbox. The bundle's publication stays first and fatal, and the
    withdrawals of D1 still go before the read.
  - With no repeat owed, a message never sent goes before the repeats of
    earlier ones to the same contact, which go after the read. The contact
    reads its mailbox in the relay's order, as it reads any reordering: a
    message that arrives before what it needs (a text before the OPEN of
    its session, whose handshake and OPEN the relay lost) is kept and read
    in its next round (INFERRED from the code; not run) if the contact
    holds no session with the sender. If it still holds the one the sender
    gave up, the message does not decrypt there: it is deleted, and read
    when the sender sends it again after the OPEN (section 4;
    `tests::restart::a_text_found_beyond_recall_before_a_restart_is_not_named_on_the_new_session`).
  - The initiator of a session counts every ratchet message it sends or
    receives towards its rekey (an offer after 50,
    docs/PQ-REKEY-V3-DESIGN.md section 6). A second receipt is such a
    message (a repeated text is not: the same ciphertext, read as a
    duplicate). With none of them a session renews its keys after more
    texts than before: the dialogue above renews once, offered in its 13th
    exchange (two carriers), nothing of a renewal left open. The earlier
    order offered in the 9th, and a second time in the last exchange, which
    ended with that renewal answered and its secret not yet mixed in (four
    carriers, one rekey completed; traced per exchange, not kept as a
    test).
  - With the app's wait of 5 s, a round sooner than the wait sends nothing
    again either way (`a_round_sooner_than_the_wait_sends_nothing_again`).
    The numbers come from test devices on one machine; the app's pace and
    phones are not run.

| failure | result |
|---|---|
| relay too slow for a request, or trickling bytes | the request fails after 30 s; the round ends as for a lost connection |
| round budget exhausted | processed envelopes are deleted, the report says so (not as a network error), the next round continues where the passes stopped |
| conversation round budget exhausted | the contacts not reached and the texts committed in the round wait for the next round; the report says so once (not as a network error) |
| relay unreachable, connection lost | `sync` reports it; nothing local changes; next sync repeats |
| relay refuses to store an envelope for a recipient (its mailbox is full) | nothing more is sent to that recipient in this round; the round goes on for every other recipient and for this device's own mailbox. The report carries `relay refused N recipient(s): Full`, which is not a network error. Nothing is sent to that recipient until a wait has passed (as between retransmissions: `retransmit_after_ms`, doubling with each refusal in a row, at most 5 minutes; kept in memory), so its envelopes keep their order. The first envelope stored for it ends the wait. Texts stay pending; a refused receipt is not acknowledged and is sent later |
| a pending message whose envelope is longer than the relay stores (`relay::protocol::MAX_ENVELOPE`, 64 KiB; possible only for a message an older build committed, through `send_text` or the raw `send_message`, before both were bounded, and since the switch to version 3 deleted every outgoing message of an earlier build, section 10, no such message remains after it; never a conversation text, since `chat_send` refuses one over 16 KiB; tracker R-26) | checked before it is sent: it is abandoned unsent, so a relay with this build's limit never refuses it (TOO_LARGE) and its frame never passes the 1 MiB limit (an error that would end the round before the mailbox is read). The messages after it to that contact go on in the same round. The report carries `gave up a pending message too large for the relay`, which is not a network error. Its send record reads abandoned: `send_text` with its id returns `Abandoned`, and so does the raw `send_message` with its id and a plaintext of at most 32,647 bytes (the original, longer plaintext is refused with `InvalidArgument` before the record is read). No history entry follows such a message, so the history's mapping of an abandoned text to `NotDelivered` is not reached by this path. Residual: a relay whose limit is smaller than this build's (but at least 32,768, the largest envelope this build sends) still answers TOO_LARGE for an older build's message whose envelope is 32,769 to 65,536 bytes long; that is handled as a FULL refusal, so the contact's queue waits behind it on every try, as before |
| SEND answer lost | the envelope may be stored; it is sent again (the relay stores it once, or the recipient sees a duplicate) |
| FETCH_AFTER answer lost (any page), connection lost between pages | the round stops; what the current pass processed is committed but not yet deleted, and comes back next round as a duplicate |
| process death between pages | same as above: committed acceptances are duplicates next round, nothing is shown twice |
| relay restarts mid-round | the round fails; senders retransmit what has no receipt. Without `--db` the relay comes back empty; with it, everything it had answered OK is still there (unless older than the TTL by the wall clock) |
| relay cannot commit a change to its `--db` file (disk full or failing) | that request gets no answer and the connection closes; the round fails as after a lost answer. SEND and DELETE keep failing until the disk is fixed; reads, and publishing an unchanged bundle, keep working |
| DELETE lost | the envelope comes back as a duplicate: no second acceptance; its receipt, not committed by the round that failed, is committed from the inbox |
| crash after a text is committed | the stored bytes are sent after restart |
| crash after acceptance / receipt commit / delete | the inbox holds the message once; its receipt is committed or re-derived from the inbox |
| crash after a receipt is accepted | applied from the inbox at the next sync |
| crash or failure between deleting a far message and its far try (section 3) | that copy is lost: a text is sent again, a receipt or GONE message when the text it answers is; a far message read but not settled is settled from the inbox at the next sync |
| commit outcome unknown | S2-B2 recovery (`recover_session`), which this layer runs itself: at the start of the next round, before it commits a queued text, and when a message for that session is fetched; the envelope stays on the relay |
| the bundle's publication fails (the rotation check, the PUT, or the record of the relay's acceptance) | the round ends before anything is read from the mailbox; the next round publishes again. A rotation committed before the failure stays: its key does not age until the relay has accepted it, and the previous key, which the bundle the relay still serves names, still answers (tracker R-6) |
| crash after a rotation committed, or after the relay accepted the rotated bundle and before that was recorded | the next round publishes the same key and records it; there is no second rotation |
| prekey record unreadable | every round fails at its rotation check, as an export would |
| device clock wrong | a key's age is the difference between two readings of this device's clock: the one when the relay accepted its bundle, and the one of the current round; it rotates when that is 7 days or more, in either direction (section 8, "Clocks"). A steady offset changes nothing; a step of the clock between the two readings moves the next rotation earlier (forward) or later (back), or makes it due at once when the difference reaches 7 days either way; every early rotation drops the older previous key early (a handshake naming it is refused once and made again); a frozen clock stops rotation by time |
| two instances on one database (two processes) | maintenance and the publication record read the prekey record again inside their transaction, so it is created once and rotated once. A first message promoted in one instance while the other rotates or records a publication fails its byte-identical precondition on the prekey record: it is deleted (nothing is stored for the user, tracker R-61), and its retransmission is answered (under the previous key after a rotation). A promotion in the other instance that commits between this instance's maintenance read and its export (maintenance first reads without a transaction, and the export is a separate read) makes the published bundle pair the current signed prekey with the new one-time prekey: until the next round rotates, a handshake under that pair is answered (so a copy of the store holding the current key could replace a second session, section 8), and one read after that rotation is refused once and made again. Production runs one sync loop; the tests use two instances in one process for creation and rotation only, and none runs this interleaving |
| going back to a build before signed-prekey rotation | not supported: that build cannot read the prekey record (186 bytes), so every round fails at the bundle export; the record is not overwritten |


## 7a. What the person sees when a round fails

A round that ends on a network failure (a report line `network: …`) also
names its kind, as a type: `SyncReport::relay_failure`, the kind of the
report's first such line, and `CoreError::Network::kind` for a call that
fails the same way (`crates/mobile-ffi/src/error.rs`, `RelayFailure`). The
app reads that field, never the English text, and shows one banner per kind
(`linkBannerText`, `android/app/src/main/kotlin/com/arcium/messenger/ui/contacts/LinkBannerText.kt`).
Nothing else changes: the round ends where it did, the app waits as long
after it as before, `errors` lists the same lines, nothing more is sent or
stored. A report that names no kind reads as unreachable.

None of these kinds is evidence against anyone: whoever is on the path to
the relay can cause some of them (as tracker R-61 says of a refused
handshake), so no banner accuses or alarms. Each says what the app saw,
and that messages wait on this device.

| kind | what the app saw | who can cause it | banner |
|---|---|---|---|
| `Unreachable` | no connection; it broke or timed out at any point (the connect, the TLS handshake, a request); Tor not available for an onion relay; a TLS handshake that got an answer that is no TLS 1.3 server (an alert, another version, plain HTTP) | anyone on the path; no network at all | "Relay unreachable: messages wait on this device and are sent when it is back." ("No network: …" when Android sees no network), as before |
| `KeyNotProven` | V2: a TLS 1.3 server answered and did not prove the pinned key: another raw public key, the pinned one without a valid signature, or a certificate instead of a raw key (`ClientError::key_not_proven`). No message was sent on that connection | anyone on the path (a Wi-Fi sign-in page that answers for every address, a network that intercepts TLS), as well as a relay whose key changed or a connection string of another relay | "Could not confirm the relay: what answered could not prove it holds the relay's key, so no messages were sent to it. A Wi-Fi sign-in page or a changed relay can cause this. Messages wait on this device." |
| `BadAnswer` | an answer that the protocol does not allow: a malformed or oversized frame, a response of the wrong type, a refusal of a request this relay never refuses (anything but a SEND, whose refusal is not a failure, and an AUTH), more envelopes than asked for, sequence numbers out of order. The round stopped there | V2: only the holder of the relay's TLS key (a relay of another build included). V1: anyone on the path | "The reply on the relay connection was not in the expected form, so this sync stopped. Nothing is lost: messages wait on this device, and the app tries again." |
| `AuthFailed` | V2: the relay refused this device's AUTH, or no AUTH could be made (the connection string's auth key is of low order). Nothing else was sent on that connection | the relay's operator; a connection string whose auth key is not that relay's (local configuration) | "This device could not sign in to the relay, so this sync stopped. Check the relay connection string in Settings. Nothing is lost: messages wait on this device." |
| `BadAddress` | the relay address is not one the core tries (section 3, `check_v1`, `RelayAddress::parse`). Nothing was tried | local configuration only | "The relay address in Settings cannot be used, so nothing was tried. Messages wait on this device." |

What each kind means for a development relay (V1, no TLS, no AUTH): it is
never `KeyNotProven` or `AuthFailed`; and since nothing on the path is
authenticated, `BadAnswer` there can come from anyone on the path, not only
from the relay.

For a relay at an onion address (section 3a): Tor not starting, needing an
update, or failing to reach the service is `Unreachable`. Tor itself checks
that the service holds the onion address's key, so a network on the way
cannot answer in its place: there `KeyNotProven` (V2) means the service
reached presents another TLS key than the connection string pins (a relay
whose key changed, or another relay's string), and `BadAnswer` on V1 comes
only from the service's operator. INFERRED from Tor's design; not run.

Limits. The kind is the first network failure's only, as the banner shows
the first line. Which kind a given real network produces is INFERRED from
rustls's behaviour, not observed: a network that intercepts TLS with a
certificate is `KeyNotProven` only if it answers the client's request for a
raw key by ignoring it (rustls then reports the certificate type); one that
answers with a TLS alert instead is `Unreachable`, and so is an answerer
that presents the pinned key and then signs with another scheme than
Ed25519, or presents no key at all (rustls reports a misbehaving peer). No
message is sent in any of these cases. The kinds tell nothing about who
caused them, by design.

## 8. Not provided

- Anonymity towards the relay, and metadata protection beyond what Tor hides
  for a relay at an onion address (section 3a). Tor for a relay at an
  ordinary address.
- Hiding sizes beyond the eight sizes of section 3, and hiding an envelope's
  kind, the clear ratchet header, timing or the number of envelopes (length
  padding, section 3). A message committed through the raw `send_message` is
  sent unpadded (an older build's messages were too, until the switch to
  version 3 gave them up).
- The sender's order of received texts. A text's payload carries no
  sequence number or time of its sender, and nothing uses the ratchet
  header's chain counter for order; the history numbers received texts in the
  order this device accepts them (`record_incoming`) and stamps them with this
  device's clock. So the relay's operator (on V1, in development, anyone who
  reaches the relay) can hold one text back and deliver a later one of the
  same contact first: both are accepted, and the history shows them in the
  swapped order with no sign. Each text is still authentic. (Tracker R-68;
  Owner, 2026-12-15: recorded here, no code change for now.)
- A notice after the update to version 3. `docs/PQ-REKEY-V3-DESIGN.md`
  section 10 says each chat shows one once; none exists (question S-3 of PR
  #321; Owner, 2026-12-15: to be built with the release preparation). After
  the update, texts in flight read `NotDelivered` and a chat may wait up to a
  day for the other phone (section 10), with nothing explaining why.
- Installing an older build over this one (INFERRED, not tested; G-7 of PR
  #321): an earlier build cannot load this build's session records (format
  byte 2) and its bundle's signature covers an object contacts no longer
  accept; this build on a store an earlier build wrote after it does not
  switch again (its marker exists) and refuses those sessions. Chats then
  need a reset; history and contacts stay. Android refuses a downgrade
  install unless forced.
- An explanation of a switch that fails (INFERRED from `lib.rs`, A-2 of PR
  #321): the app starts, but every call that sends, receives or adds a
  contact returns the switch's error and tries the switch again; the user
  sees failed actions with no reason given.
- Authentication of relay clients on V1 (development only): anyone reaching
  such a relay can read (only ciphertext, with sequence numbers that show
  when each envelope was stored: section 3) or delete a mailbox, or replace a
  bundle (refused by the initiator's identity check). On V2 only the owner
  and the relay's operator can. On both, denial of service is possible.
- Refusal feedback beyond the refusal of section 6: a relay can withhold a
  refusal (the initiator then keeps retransmitting, as before refusals
  existed), and a refusal lost after the relay accepted it is sent again
  only when the initiator retransmits the handshake and the per-contact
  limit of section 6 allows it (10 minutes after the last refusal to that
  contact); until then the initiator waits. A refusal queued but not yet
  stored is lost if the responder's process ends.
- Hiding whom a device knows from a mailbox writer and a reader of the
  mailboxes. A refusal of a forged handshake shows a reader that the
  refuser has the named initiator as a contact (it proves it to nobody
  else); so does a message kept rather than deleted (section 3). On V1, in
  development, anyone who reaches the relay reads the mailboxes and can plant
  forged messages and handshakes naming X. On V2 only the relay's operator
  reads them or can plant envelopes naming X (tracker R-9): another sender
  can count the free places in the owner's mailbox (SENDs accepted until
  FULL), but plant only envelopes naming itself, so the count shows only
  whether the owner keeps that sender's own messages: whether it has pinned
  that sender and has no session with it yet, which a real handshake
  shows as well. (An envelope of a pinned sender also stays, for that
  round, when a commit on the session has an unknown outcome and is
  recovered first, and after any other error the round only reports, such
  as a failed store read; an envelope of a sender not pinned never stays.)
  Counting fills the mailbox, so it is visible and stops
  delivery to its owner until messages are fetched and deleted. Sending one
  stored envelope again no longer shows it through the answer's bytes,
  which are the same one byte either way, nor, as far as section 3
  measured, through a search whose time grew with the mailbox's contents.
  What section 3 lists as still showing stays: FULL, the answer time within
  the differences measured there (including the dearer first commit after
  a large DELETE), the wait of every request while the owner's DELETE
  commits under the relay's one lock (R-28: a stranger sees when the round
  ran by timing even a GET_BUNDLE), GET_BUNDLE, and what the sequence
  numbers in FETCH results show their reader: the time, relative to a
  random origin, at which the relay stored each envelope, which includes
  that lock wait; the count of envelopes inside a burst of more than one per
  microsecond; and the rate of the relay host's clock (section 3). Two of
  one's own numbers no
  longer give the exact count of envelopes stored for others in between,
  but a client flooding its own mailbox can still mark individual stores by
  others through the longer gaps that contain them (section 3).
- Authenticity of the "newer version" notes (section 6). The version byte of
  a bundle and of a handshake is not authenticated before it is read: whoever
  can serve a bundle for a contact (the relay's operator; on V1, in
  development, anyone, since PUT_BUNDLE is unauthenticated there) can make
  this device show "update this app to write to them", and whoever can store
  an envelope naming a pinned contact as its sender (the operator; on V1,
  anyone) can make it show "update this app to talk to them" (it then stays
  until a session with that contact exists, the user resets the session or
  resolves a session conflict, or the missing-bundle note replaces it) and
  draw a refusal of reason 4 to that contact, which the contact drops since it names
  no handshake of its own. Such a refusal takes the per-contact refusal slot
  for 10 minutes, as a forged version-1 handshake already does. The notes
  carry no link and no version number; withholding the bundle or the
  envelopes, which the same parties can do, stops delivery as well.
- Protection against key-compromise impersonation of refusals. A refusal is
  authenticated by a MAC both parties can make, so whoever holds the
  initiator's identity secret can make one the initiator accepts, and so end
  its pending first contact (its texts become `NotDelivered`) and make it
  start again. That secret already allows impersonating the initiator.
  The same holds for a withdrawal notice (section 6, reason 5): whoever
  holds a device's identity secret can make a notice "from" any of its
  contacts that the device accepts, ending a responder session it holds
  made from that contact's handshake (its texts become `NotDelivered`) and
  making it start again, as a forged reset would.
- Automatic resending of texts a refusal, a conflict resolution or a GONE
  message marked `NotDelivered`.
- Naming a late message far into an older receiving chain (tracker R-21):
  a message of a chain the session no longer knows is named in a GONE
  message on its second arrival (section 4), unless reaching it would
  need a far skip (it lies more than 1,000 positions into its chain, or
  its `pn` is more than 1,000 past the current chain's position): it is
  then left to the far-skip path (section 3), where its try fails, and
  its sender keeps sending it until the user cancels it. After a restart
  of this device such a message needs two arrivals again, and a mailbox
  writer who sends 256 or more forged ones of that kind between two
  arrivals pushes its note out. A GONE lost
  after the relay accepted it is named again only when the sender sends
  the message again.
- A bound on GONE messages sent again. A sender that does not act on a GONE
  (a build before GONE, or a pending message that is neither a text nor a
  rekey carrier, such as OPEN or one committed through the raw
  `send_message`: a named text or carrier is abandoned, sections 4 and 4a)
  keeps sending the message, and repeats draw later GONE messages, ever further
  apart (section 5, "Answers to repeats"), each leaving a send-id record: as
  a repeated text draws receipts (tracker R-37).
- Naming against a mailbox writer. Whoever can put envelopes in the
  mailbox (section 3: on V2 the relay's operator or whoever holds the
  contact's identity secret; anyone on V1) can fill the 256 places of each
  round's GONE, and the 1,024 notes, with ids of messages of its own, so that a genuine late
  message is never named: a header of a key the session does not know,
  sent twice, is enough (or 256 of them sent once, between two arrivals of
  a genuine message of a forgotten chain), no header of the session needs
  to be seen. A
  relay can as well withhold the GONE. Its size (section 3) shows a reader
  of the mailbox roughly how many ids it names (up to 4 in 256 bytes, up to
  12 in 512, 28 in 1024, 60 in 2048, 124 in 4096, 252 in 8192, up to 256
  in 16384), so roughly how many late messages were found.
  Such a message draws a GONE only from a session that has received from
  the contact, so the writer also learns that this device has one: an
  answer that depends on whom the owner pinned and talks to, next to
  tracker R-9, accepted with this rule (Owner, 2026-11-20). On V2 the
  relay's operator sees the session's envelopes anyway.
- One provisional handshake per contact. A mailbox writer (section 3: on V2
  the relay's operator, on V1 anyone) can keep replacing a
  contact's recorded handshake before its first message arrives; the genuine
  one is then
  retransmitted and takes over. Since option B this also holds beside an
  established session, where a record stays until the session is retired:
  a writer can delay a genuine restart this way, and every message that
  fails to decrypt on such a session costs one X3DH and one first-message
  trial. That delays first contact; it creates no
  session and consumes no prekey. Each such first message costs the responder
  one X3DH and one ratchet step. The same holds for the handshake recorded
  beside a device's own unconfirmed session (section 10, "Conflict"):
  replacing it keeps a genuine first message from authenticating, which
  delays the conflict being shown, as withholding envelopes does; and each
  message from the contact that does not decrypt under that session costs
  one X3DH and one ratchet step more (including up to `MAX_SKIP` (1000)
  skipped-key derivations, which a forged header can ask for), under the
  store lock. It is bounded by what the sender can store in the mailbox; it
  was not measured. A beside record that cannot be read counts as none: the
  check is reported and the message deleted, and the round goes on.
- Free far skips. A message of an existing session more than `MAX_SKIP`
  (1000) positions ahead in its chain is decrypted with a far skip, which
  derives up to `MAX_FAR_SKIP` (100,000) chain keys for each chain it
  crosses before the message authenticates, under the store lock: about
  47 ms for one chain and 88 ms for two in a release build on one 2.1 GHz
  Xeon core (phones not measured). A session tries one only after
  `FAR_SKIP_WAIT` without accepting a message (section 3), one per sync
  round, and a round at most four (`FAR_TRIES_PER_ROUND`;
  `sync_conversations` may run two rounds). A far message without a try is
  deleted, as one that does not decrypt is, so nothing is kept for a
  reader of the mailbox to count (tracker R-9). A mailbox writer (section
  3) can make forged far messages: no header of the session is
  needed, a key it never saw and a position past 1,000 are enough. One
  costs a try once its own chain's wait is over, and one ahead of a
  genuine far message takes that session's try; four "from" four contacts
  take the round's. For as long as the writer keeps doing it, a genuine
  far message is not read: a denial of service, as filling the mailbox is.
  The wait is kept per chain, so such a forgery starts no genuine chain's
  wait; one naming the genuine chain's key (its header is visible to the
  relay's operator, and to anyone on V1) does, and the genuine chain may
  then be skipped to without waiting. Forgeries can also hold a far skip
  back: one ahead of each genuine far message takes the session's single
  judgement in that pass, and four keys of their own judged between two
  passes in which the genuine chain is judged drop its wait, which then
  starts again (`FAR_CHAINS_PER_SESSION`). For as long as the writer keeps
  doing it, and for up to `FAR_SKIP_WAIT` after it stops, the far skip
  does not happen. And a far try takes tens of
  milliseconds where a message that does not decrypt takes microseconds,
  so whoever can time the round may tell a contact with a session from a
  stranger (next to tracker R-9). The first far message of a chain also
  costs a store write in that round (`farwait:v1`, section 3; the same
  chain again at most once a minute, unless its previous write failed), which a far message "from" a
  stranger does not, so a mailbox writer can see the same in the first
  round, without waiting.
- Delivery against a relay that withholds for longer than `FAR_SKIP_WAIT`.
  A relay that withholds the start of a run of more than 1,000 texts (on
  each retransmission) while passing the later ones makes this device
  skip to them after the wait: the withheld texts can no longer be read.
  Those that arrive are named back and read `NotDelivered` (section 4), so
  their sender can send them again, except, once the chain the skip left
  is no longer among the last 32, those whose reaching would need a far
  skip (more than 1,000 positions into it, or a `pn` more than 1,000 past
  the current chain's position), which stay pending until the user
  cancels them. The relay cannot tell this device
  apart from one whose gap nothing fills; before far skips, it could stop
  that direction for good instead.
- A far-skip wait independent of this device's clock (tracker R-14). The
  wait is stored (section 3) and read from this device's wall clock, as
  the Owner chose on 2026-11-19: a far skip is due once the clock reads
  `FAR_SKIP_WAIT` or more after the chain's first sighting, and a reading
  earlier than that sighting makes it the first sighting again. So the
  wait goes on across restarts and while the app is not running: after
  an absence of `FAR_SKIP_WAIT` or more, the first round may try the far
  skip, unless that pass accepts a message of the session. A step of the
  clock forward between two readings shortens the wait (also a clock set
  back before the first sighting and then corrected), so a far skip may
  come before the sender has sent again what it holds (what is skipped
  then is lost as above); a step back that stays after the first
  sighting lengthens it; a clock frozen, or held back by an attacker,
  holds the far skip back for as long as it stays so. Before, the wait
  was in memory and a device whose process never lived `FAR_SKIP_WAIT`
  kept waiting.
- Naming a message lost before a far skip's kept keys on a chain the skip
  left (tracker R-14): the skip to `pn` drops up to about 99,000 positions
  of the chain being left. A lost text from there is named in a GONE
  message like any late message of a chain left (section 4) while that
  chain is among the last 32 left (a header of such a chain never takes
  a far try), and after that too, on its second arrival, unless reaching
  it would need a far skip (more than 1,000 positions into its chain, or
  a `pn` that far past the current chain's position): then it may cost a
  far try, which fails, and its sender keeps sending it until the user
  cancels it.
- A far skip for a sender that is not sending. The wait assumes the sender
  syncs while far messages arrive, so that it sends again what fills a
  gap. A text the sender holds but has not sent again within
  `FAR_SKIP_WAIT` of the first far message, while this device accepted
  nothing from it, is lost to a far skip; it is named back and reads
  `NotDelivered` when it arrives later (section 4), unless reaching it on
  a chain the session no longer knows would need a far skip.
- A second initiator racing for the same one-time prekey is refused and
  starts again (section 6). With k contacts racing, the k-th may wait up to
  about 10 minutes per further refusal (the per-contact limit).
- A one-time prekey kept across a confirmation. Every confirmation of this
  device's own session replaces its one-time prekey (section 10,
  "Conflict"), and the previous signed prekey with it (the next round then
  rotates the signed prekey, tracker R-6), so another contact whose first
  contact under it is in flight
  is refused and starts again, and the texts it had committed read
  `NotDelivered` for its user to send again; so is a contact's restart in
  flight ("Reset"). At most once per confirmation of an own session.
- Protection of an established session after a key compromise (option B).
  A restart is authenticated by X3DH alone, so two secrets each suffice to
  replace an established session and then read and write it as the
  contact: the contact's identity secret, and a signed-prekey secret this
  device still holds (key-compromise impersonation, which also makes a
  first contact or a conflict "from" any pinned contact; with it, X3DH's
  first DH, `DH(signed prekey, contact's identity key)`, needs no secret of
  the contact). Its holder must also put envelopes in the mailbox as the
  contact (on V2 the relay's operator; on V1 anyone who reaches the relay;
  with the contact's secret, anyone). The signed prekey is rotated (tracker
  R-6, "Rotation of the signed prekey" below), so a copy of this device's
  store works this way only until the key it holds is gone:
  - at the first round after the one-time prekey changed (a first contact
    accepted, a confirmation of an own session, the replacement of option B,
    or the holder's own accepted forgery);
  - at the latest about two periods (14 days by this device's clock) after
    the relay accepted that key, counting only rounds that publish their
    bundle. A key ages only once the relay has accepted it, so a relay that
    refuses or cuts the bundle's publication delays this (the copied key is
    not removed while its successor is unaccepted) for as long as it does
    so; meanwhile every round of the device fails before it reads the
    mailbox, so the device processes nothing and shows the relay errors.

  Within that time, with one instance on the database, a copy allows at
  most one session replacement or first contact: the one accepted consumes
  the one-time prekey and the previous key in the same write, and the next
  round rotates before a new one-time prekey is published. (With two
  instances, a promotion in one can be published by the other before it
  rotates, section 7.) A conflict beside an own unconfirmed session can
  still be raised meanwhile, more than once (that check only reads). Not bounded:
  - the identity secret is in the same store, and its holder can sign
    signed prekeys of its own, impersonate this device to its contacts and
    restart its sessions there, for as long as the identity is used;
  - malware with lasting access gets every new key;
  - a rollback of the store (S2-B2 section 8, D-009) brings old keys back
    until they are rotated out; a restored key due by time stays about one
    more period as the previous key.

  Before option B such a compromise could not replace an existing session,
  and the Double Ratchet's fresh DH steps ended the reach of a stolen
  session state; within that window healing no longer bounds it. The only
  sign is `peer_reset` ("the contact restarted the secure session"), the
  same notice as a genuine restart. Confirmed at runtime:
  `tests::spk_rotation::a_copied_store_cannot_replace_a_session_once_its_signed_prekey_is_gone`,
  `a_copied_store_replaces_at_most_one_session`.
- Restarts and the relay. A relay that withholds the first message of a
  restart keeps the contact's device on the old session, which the
  restarting device can no longer read; texts wait until the relay passes
  it, as when it withholds anything else (once the one-time prekey it names
  has changed, or the signed prekey it names is no longer held, the
  restart is refused and made again). A store written
  before option B did not replace its one-time prekey when its own session
  was confirmed, so a genuine handshake of the contact built from it, which
  this device never saw (the operator withheld it during a simultaneous
  start the contact then gave up), could later replace the established
  session with one the contact no longer holds. The first round of a build
  with option B on such a store replaces the one-time prekey once
  (`ArciumCore::replace_prekey_once`), which closes that; another contact's
  first contact in flight under the old prekey is refused once and starts
  again.
- Rotation of the signed prekey (tracker R-6). At the start of every round
  (section 6, "Signed prekey"): 7 days after the relay first accepted it,
  with the old one kept as the previous key for one more period; and at the
  first round after the one-time prekey changed, without a previous key.
  The previous key answers only together with the one-time prekey it was
  published with. Every answered handshake uses a one-time prekey (tracker
  X-6), which is replaced when a first message under it is accepted, and
  whenever this device's own session is confirmed (section 10,
  "Conflict"). After that, the identity, the signed prekeys and the prekey
  record this device keeps do not derive the keys of a first message under
  it. Before it, they do, but only while the signed prekey it names is
  still held, at most about two periods of rounds that publish the bundle
  (see "Protection of an established session" above): whoever later takes this device's
  store, and holds a copy of the messages (the relay's operator can keep
  one), can read the first messages of handshakes built from bundles that
  name keys in the copy, without being seen. Those are the next first
  contact under the one-time prekey held then, and the first messages of a
  handshake never accepted here while its one-time prekey stays published
  (one the relay withheld, one from a contact deleted before it arrived or
  while a conflict with it was shown, one beside a session this device
  gave up whose contact never sent it again). Later bundles name a signed
  prekey the copy lacks. What remains:
  - whoever holds the identity secret can sign a signed prekey of their
    own, which rotation does not stop;
  - the plaintext of messages read here stays in the history and inbox,
    which a leak of the store exposes anyway;
  - a replaced secret is dropped and wiped in memory (x25519-dalek wipes a
    `StaticSecret` on drop: read from its source, not observed on a device,
    H-8), and moves of secrets can leave stack copies (H-7);
  - on disk the record is rewritten in place with SQLite's `secure_delete`
    on; whether that overwrites the old cell on an update is not shown
    (the F-10 test covers a delete), and the rollback journal is unlinked,
    not overwritten, so old encrypted pages may stay on flash;
  - a responder session an older build stored at generation 0 (S2-B2
    section 4b) keeps a copy of the signed prekey of its time in its
    ratchet until its first message; it no longer answers a handshake,
    since the prekey record decides that.

  The cost: an initiator delayed by more than about one period between
  fetching the bundle and this device reading its handshake, or a conflict
  left unresolved that long, is refused and starts again, and its committed
  texts read `NotDelivered`.
- Clocks (tracker R-6). The age of a signed prekey is read from this
  device's clock, which is accepted and documented (Owner, 2026-11-19; to
  be reconsidered at the security audit). The age is the difference
  between two readings of that clock: the one of the round in which the
  relay accepted the key's bundle, and the one of the current round. The
  key rotates when the difference is 7 days or more, in either direction
  (`plan_rotation`). So:
  - a steady offset has no effect;
  - a step of the clock between the two readings moves the next rotation:
    earlier for a step forward, later for a step back; and it is due at
    once when the difference reaches 7 days either way (a clock that was
    behind when the key was published and is then set right counts as a
    step forward);
  - every early rotation, forward or back, drops the older previous key
    early, so a handshake naming it is refused once and made again;
  - a frozen clock, or one an attacker holds, stops rotation by time,
    which is no worse than before rotation existed, while a change of the
    one-time prekey still rotates an active device;
  - a clock that jumps by a period every round rotates every round, so
    first contacts keep being refused; that needs control of the clock,
    and an attacker in the network path can block the relay anyway.
- The bundle changes about once a week while the device is online (tracker
  R-6): a rotation by time publishes a new signed prekey, and `GET_BUNDLE`
  needs no authentication. Whoever can fetch the bundle (anyone who knows
  the device's key) can poll it and learn roughly when the device ran its
  first round after each 7-day mark, for example when it came back after a
  long absence. A change of the one-time prekey already changed the bundle
  before rotation existed.
- Simultaneous initiation: if both users start a session with each other
  before either handshake arrives, each device holds an unconfirmed initiator
  session and records the other's handshake beside it, so neither proceeds
  (no fork: each side's messages fail to decrypt at the other and write
  nothing). Nothing resolves it automatically. The conflict is recorded and
  shown once the other side's first message authenticates under its
  handshake, and the user of one device resolves it (section 10).
- Protection against a replayed conflict (the residual of tracker R-13). A
  forged handshake or first message raises no conflict any more. A genuine
  handshake and first message replayed later still do, if this device never
  accepted that handshake and can still answer it: the one-time prekey it
  names is still the published one, and the signed prekey it names still
  held, at most about two periods of rounds that publish the bundle
  (tracker R-6; S2-B2 section 4c). Whoever reads this
  device's mailbox on the relay can capture them: on V2 the relay's
  operator, on V1 anyone who reaches the relay. Once the contact accepts
  this device's session and its receipt arrives, the conflict clears by
  itself. A handshake that created a session here cannot be replayed this
  way: its one-time prekey was consumed and replaced.
- Protection against every dead end of a resolved conflict. A resolved
  conflict could dead-end the conversation: the resolving device waits for
  the contact's session, while the contact holds an established session
  made from the handshake the device gave up. No replay and no attacker are
  needed for that: ordinary timing (a message waits for the other device's
  next round) and a reset on the contact's side, before or after the user
  resolves, reach it (`docs/PRE-CONFIRMATION-DESIGN.md` section 3; ten
  seeds of the long test). The withdrawal notice (section 6, reason 5) ends that case:
  the contact gives that session up and starts again. It does not end
  these: a relay that withholds the notice for good (the dead end then
  stays as before the notice; a relay can withhold any envelope); a
  contact on a build without the notice; a dead end reached before the
  resolving device ran a build with it (no withdrawal was recorded); and
  two given-up sessions held crosswise. The last: the resolving device
  accepts a session the contact gave up by a reset (a late copy of its
  handshake and first message is enough, whether the contact gave it up
  before or after; so is one the relay replays), the contact accepts the
  device's given-up handshake, and the notice does not reach the contact
  while it holds that session (the relay withholds it, or it is not due
  again before the device accepts the late copy). Then each holds the
  session the other gave up, both show it established, and no text is
  read: a reset sends no notice, and the device owes none once a message
  of the contact authenticated on the session it holds
  (`tests::dead_end::two_given_up_sessions_held_crosswise_still_need_a_reset`).
  In each the way out is a reset on either device, or deleting the
  contact on both devices (section 10). A notice the relay held back and
  delivers just before the new handshake of a reset on the resolving
  device can still make the contact start a session of its own: a
  conflict, which the users resolve again.
- Hiding a resolved conflict from the relay. A withdrawal notice is a
  refusal envelope whose reason byte (5) the relay reads in the clear, so
  it learns that the sender gave up a session with the recipient, and when
  (a refusal already shows that a handshake was refused).
- Read receipts; multi-device; group messaging; attachments.
- Protection against a full mailbox. Paging (section 3) only stops kept
  envelopes from hiding later ones. Anyone who can reach the relay can still
  fill a mailbox to its 4096 entries (SEND is then refused; on V2 by
  authenticating as any key of its own); on V1 anyone can
  also delete from it, on V2 only its owner and the operator. A full mailbox stops delivery to its owner only: a sender's round goes
  on for its other contacts (section 7). And a relay that keeps appending
  can keep a round busy up to its bound with the rest of the mailbox out of
  reach until the next round. No relay availability or denial-of-service
  resistance is claimed.
- Everything S2-B2 does not provide: power-loss durability, rollback
  detection, exactly-once delivery to the application.

## 10. Conversations

`network/chat.rs`: what an application shows. The durable layer keeps a text
only until its receipt (outgoing) or until it is marked read (incoming), so
the chat layer keeps a history per contact in the same encrypted store: one
entry per logical message, never written by the ratchet.

| entry state | means |
|---|---|
| `Queued` | recorded under the application's id; not encrypted (no session that can send yet) |
| `Pending` | committed to the outbox (encrypted) |
| `Transmitted` | the relay accepted it; nothing is known about the peer |
| `Delivered` | the peer's authenticated receipt arrived (its device committed it); not a read receipt |
| `NotDelivered` | given up: with its session (a conflict resolution, a reset, the restart after a refusal, the contact's restart or withdrawal), or named by the peer in a GONE message (it arrived after its key was gone); never sent after that (tracker R-55), though a copy sent before its session was given up may still have reached the peer |
| `Cancelled` | given up by the user (`cancel_text`); no longer sent, and a copy the relay already accepted may still be accepted by the peer |
| `Received` | a text from the peer |

- **Sending.** `chat_send(peer, app_id, text)` records the entry first, then
  commits it with `send_text` under the same id when a session exists that
  can send (a responder session of S2-B2 section 4b cannot; the text waits,
  and the round goes on to fetch). Every
  step repeats with that id, so a retry or a crash between the steps finds
  the committed message; a text is never encrypted twice. A state only moves
  forward.
- **Receiving.** A received text is recorded with an index on its message id
  in one transaction, then marked read. After a crash between the two it is
  listed again and skipped: each text appears once in the history. Delivery
  from the inbox stays at least once; the history deduplicates it.
- **Delivered.** A committed text leaves the outbox only on the peer's receipt
  or when abandoned, and the durable send record tells the two apart
  (section 5). A text that left the outbox is `Delivered` only if its record
  says acknowledged for its own message id; with or without a session.
- **Sessions.** `sync_conversations` runs `sync` first, so a waiting handshake
  from the contact and its first message are accepted, and only then starts a
  session for a contact with queued texts and none yet (within the round's
  budget, section 7). A recorded handshake
  whose first message has not arrived is not a session and does not stop that
  (both sides then hold their own unconfirmed session: the conflict below).
  `Established` means a message from the contact authenticated under the
  session here, and nothing else. A bundle that does not match the pinned
  card is refused and flagged (`identity_mismatch`); a missing bundle leaves
  the text queued with a note, and so does a bundle of a version or suite
  this build does not support ("update this app to write to them", section
  6); a contact's handshake of such a version sets a like note ("update this
  app to talk to them"). A bundle or handshake of an earlier version sets
  "this contact uses an older version of the app: they have to update it
  before you can write to them" ("talk to them" for a handshake), and a
  bundle below the contact's version floor would set "this contact's keys
  look older than ones already seen: your texts wait until the relay serves
  their current keys" (`docs/PQ-VERSION-FLOOR-DESIGN.md`; not reachable in
  this build, which knows one version). Every note is cleared
  once a session with the contact exists, except the one note a session can
  have: on the session's initiator, that its keys have not been renewed for
  a while (section 4a, which says when it is set and goes).
- **The switch to version 3** (`crates/mobile-ffi/src/switch.rs`;
  `docs/PQ-REKEY-V3-DESIGN.md` section 10). The first start of this build on
  a store an earlier build wrote retires every session once, before any call
  that syncs, sends, receives or adds a contact runs (each such call runs
  the switch again first, and fails while it fails, until its marker
  `switch/v3` exists). Every session, handshake record and record that
  exists for a session is deleted, and so is the prekey record (the first
  round makes a new one); texts nobody acknowledged are given up as a reset
  gives them up and read `NotDelivered` ("Send again"; Owner decision Р71 а).
  For each contact the device with the greater identity key starts the first
  version-3 session at its next round, with no text needed; the other waits
  for the contact's handshake (`AwaitingPeerSession`) until a session exists,
  its user resets, or, at a round with a text queued, a day has passed
  since it first saw the contact's version-3 bundle (Р72 а, Р73 а; with no
  text queued it fetches nothing and records no sighting). Pinned cards, the history and the
  message records stay. Both of the Owner's devices must update before they
  can talk again.
- **Conflict.** A handshake from a contact whose session here is an
  unconfirmed start of our own raises nothing by itself: its bytes are
  public, so a mailbox writer (section 3) can send one "from" the contact
  (tracker R-13). It
  is checked against this device's prekeys and recorded beside our session
  (S2-B2 section 4c), replacing one recorded before. The conflict is
  recorded when a message from the contact that does not decrypt under our
  session authenticates as the contact's first message under that
  handshake, which needs the contact's identity secret or a signed-prekey secret this device still holds (section 8, "Protection of an established session"). Nothing is stored
  for that message, and it is deleted from the relay like any message that
  does not decrypt here: the contact keeps it in its outbox and
  retransmits it, with its handshake, until our receipt (which no session
  here can give) or until it gives that session up itself. So it is still
  being sent when it can be accepted, which is only after our session was
  removed. A handshake that cannot be answered here (its one-time prekey
  was consumed, or its signed prekey is neither the current nor the
  previous one) raises nothing
  either; it is refused as section 6 describes, so a genuine contact gives
  that session up and starts again, and a refusal elicited by a forged one
  names no handshake the contact holds and is dropped there. Builds before
  this change recorded the conflict on a handshake alone; that stored flag
  is no longer read, so a false conflict such a build recorded is neither
  shown nor resolvable, and a genuine one is recorded again from the
  contact's retransmitted first message. (A dead end such a build reached
  by resolving a false conflict stays until a reset on the waiting device,
  or deleting the contact on both devices: no withdrawal was recorded for
  it.)
  Only the device with the greater identity key may resolve it
  (`resolve_session_conflict`), and only when its user asks. That device marks
  its committed texts `NotDelivered`, abandons them, removes its unconfirmed
  session (allowed by S2-B2 section 6a: nothing was received on it), and waits
  for the contact's handshake, which the contact retransmits. Before it
  removes the session it records a withdrawal for the contact, in the
  transaction that sets the wait, and sends the notice while it waits
  (section 6, reason 5). The user can
  send those texts again as new messages. Nothing is removed automatically.
  A text committed concurrently, between the marking and the abandoning, is
  abandoned too and shown `NotDelivered` from its record; one committed after
  the abandoning makes the removal refuse (`PendingOutgoing`), and calling
  again completes it.
  A forged handshake or first message can no longer raise a conflict. A
  replay can still raise a false one: a genuine handshake and first message
  of a session the contact has since given up, captured from the relay,
  which this device never accepted and can still answer (section 8).
  If the contact goes on to accept this device's original handshake (after
  a false conflict, or after the contact reset its own session,
  `docs/PRE-CONFIRMATION-DESIGN.md` section 3), it holds a session this
  device no longer has: the withdrawal makes it give that session up and
  start again, and this device accepts the new one. Where the notice does
  not help (section 8: a relay withholding it, a contact on a build
  without it, two given-up sessions held crosswise), the two devices
  dead-end: this device waits for a handshake that never comes, or both
  hold sessions the other gave up, and no text is read; the way out is a
  reset on either device ("Reset", below), or deleting the contact on
  both devices (tracker R-13; options in
  `docs/SESSION-RECOVERY-OPTIONS.md`). On the
  device with the smaller key, a false conflict clears by itself once the
  contact confirms the session.
  When a message from the contact confirms this device's own session, the
  handshake recorded beside it is discarded, and in the same transaction
  this device's one-time prekey is replaced (tracker R-6, option B): a
  first message of the contact under that handshake may have
  authenticated here, read with the prekey, and the contact gave that
  session up; and a handshake of the contact this device never saw,
  replayed later, must not replace the established session ("Reset",
  below). Another contact's handshake that names the replaced prekey is
  refused and starts again, as when a first message consumed it (section
  6).
- **Reset.** `reset_session(peer)`, on the user's request, starts the
  secure session again (option B; Owner decision 2026-11-18: only the user
  starts it). It works without a connection, in any session state but a
  conflict (resolve that instead; the one exception is a reset cut off,
  below), also with no session (the dead end after
  resolving a conflict, `AwaitingPeerSession`, where the withdrawal of
  section 6 does not end it). A commit whose
  outcome is unknown is settled first. A session record that cannot be read
  is refused with nothing changed (delete the contact instead, option C).
  The contact's device must run a build with option B: an earlier build
  drops a handshake beside an established session, so the resetting device
  waits until the contact updates (or both delete each other and exchange
  cards again). The update replaces the contact's one-time prekey once, so
  the waiting restart is refused and made again: the texts the resetting
  user wrote while waiting read `NotDelivered` and must be sent again, as
  must the contact's texts on the old session. The texts committed to the current
  session, also one committed by a send on another thread while the reset
  runs, are marked `NotDelivered` and abandoned, the
  session is removed (S2-B2 section 6a, `retire_session`), and the next
  round starts a new session from the contact's current bundle, also with
  no text queued (a later one if the room for answers to the contact does
  not allow a start yet, section 5). The contact's device records the new handshake beside
  its established session; when the first message under it (the OPEN that
  goes with every handshake) authenticates there, the contact's device
  marks its own texts committed to the old session `NotDelivered` (a text
  whose receipt it read earlier in the same round reads `Delivered`),
  abandons them, removes that session and accepts the new one, all before
  deleting the message from the relay, so a crash at any step repeats it.
  The notice below is written in the transaction that removes the session,
  and on the resetting device so is its request to start again, so a crash
  cannot leave the old session gone and no new one coming. A process death
  after the abandoning and before the removal can leave an unconfirmed
  session of this device's own whose OPEN is abandoned. The contact makes
  a session from the OPEN alone. Unless it accepted that one before the
  death, it never will, and if it started one too, its device, resolving
  that conflict, would wait for the OPEN for good. The next round therefore completes the
  reset, before it reads the mailbox, and so does calling it again, also if
  a conflict was recorded since. The conflict goes with the session: the
  contact's own session is then accepted, or a genuine conflict is recorded
  again under the new one. Texts committed to the session in between read
  `NotDelivered`. A restart after a refusal cut off at the same place is
  completed the same way. A conflict resolution cut off there is not: its
  wait, recorded first, tells it apart. That wait can also remain beside a
  session made after a refusal of the one being resolved; a reset of that
  session cut off there is completed only by calling it again (or by
  resolving, if a conflict shows). A text the
  contact sent on the old session that arrives in the same round as the
  restart can enter the history after a text of the new session (only the
  order differs). Its
  conversation then shows `peer_reset` ("the contact restarted the secure
  session") until its user sends a text or resets. A handshake alone, a
  forged first message, or a replay of a handshake older than the session
  replaces nothing (its one-time prekey was replaced when the session was
  confirmed, above). A restart the contact's device can no longer answer
  when it arrives (the one-time prekey it names was consumed by another
  first contact, or replaced at a confirmation, since the bundle was
  fetched, or the signed prekey it names was rotated out, about a period
  or more after the fetch, tracker R-6) is refused there, as in section 6, and the restarting device
  makes it again from the current bundle (`restart_after_refusal`); texts
  it had committed to the refused start read `NotDelivered`. A late copy
  of the handshake the contact's own responder session came from is never
  refused: its initiator retransmits it until the receipt arrives, and a
  refusal would end the session it just made. The responder device records
  which handshake that was (S2-B2 section 4c, `hsacc:`), by the keys it
  derives rather than its bytes, so a relay that replaced the initiator's
  ephemeral key with another encoding of the same keys before the
  responder read it gains nothing (second review of option B). For a
  responder session stored by an older build there is no record, and such
  a copy is refused, which ends the initiator's session only if the responder's
  receipt has not reached it yet (the restart that follows replaces it on
  both). When both users reset before either new handshake
  arrives, each device holds a new unconfirmed session and the other's
  handshake beside it: the conflict above, resolved as above (Owner
  decision). What either side sent on the old session after the other gave
  it up cannot be read and reads `NotDelivered` once given up there; a text
  given up at a reset may still have been read by the contact before it
  restarted, so `NotDelivered` here means "given up", not "never read".
  **At most one restart per contact in ten minutes** (`RESTART_INTERVAL`,
  `NetworkMessenger::restart_due`). Every accepted restart consumes this
  device's one-time prekey, the only one its bundle holds, so another
  contact's handshake built from that bundle is refused and made again. A
  contact that restarted after every new bundle could keep all others from
  starting or restarting a session. So within ten minutes of accepting a
  contact's restart, or of acting on its withdrawal (section 6), the device
  accepts no further restart by it: the handshake stays recorded, its first
  message is dropped unchecked and sent again by the contact, and the old
  session stays. After a withdrawal, which removes the session, the
  contact's first message may make a new one at once; the two together are
  its one restart. If it had already restarted or withdrawn within the ten
  minutes before, its first messages make no session until ten minutes after
  this withdrawal: they wait on the relay, and this device starts the
  session itself; that the contact has started one too is then the conflict
  above, which a user resolves. The cost: a user who resets twice within ten minutes waits
  up to that long, plus the wait before the first message is sent again (at
  most 5 minutes), for the second to take effect; longer if another contact
  consumes the prekey meanwhile, since the restart is then refused and made
  again (section 6). What the contact writes meanwhile on the old session
  reads `NotDelivered` afterwards. Limits: the times are in memory, so a new
  process accepts one restart per contact at once; one contact can still
  take the prekey about twice per interval (a restart, then a withdrawal
  after which this device's own next session is confirmed), and three times
  in a burst, since a first message that makes a session where there was
  none is not counted; several contacts acting together each have their own
  interval; the ten minutes are counted by the monotonic clock, which on a
  phone does not run in deep sleep (INFERRED, not measured), as are the
  refusal interval and the waits before sending again. A bundle with several
  one-time prekeys would remove the contention; it is another bundle format.
- **Deleting a contact.** `delete_contact(peer)`, on the user's request,
  removes in one store transaction the pinned card, the name and flags, the
  whole history, and the session in any state (established, unconfirmed, in
  conflict, unreadable or absent) with its handshakes, pending outgoing
  texts and pending incoming messages (S2-B2 section 6a, "Forgetting a
  peer"). Pending texts are marked abandoned there, so none is ever read as
  delivered; the `seen:` and `sendid:` records stay, so nothing is
  encrypted twice and nothing already received is new again. Undelivered
  texts are lost, and the contact is told nothing: it keeps its session,
  and a new handshake from this device is recorded beside it. If this
  device adds the contact again and sends a text, the first message of
  the new session replaces the contact's session there, as a reset does
  ("Reset", above), if the contact runs a build with option B. Both users
  can also delete each other and exchange cards again; the next text then
  starts a new session, with any build. Deleting again, or deleting someone who is not a contact, is
  harmless. If the session under the contact's handle is another contact's
  (section 2), that session and what is stored under the handle stay, and
  everything of the deleted contact goes all the same. Every chat record is written in a transaction that first finds
  the card still pinned, so a call that read the contact before the delete
  writes nothing for it after (a user action then fails as for any
  non-contact), and a re-added contact inherits no history or flag.
- **Cancelling a text.** `cancel_text(peer, app_id)`, on the user's request,
  gives up on an own text not yet final (`Queued`, `Pending` or
  `Transmitted`; tracker R-15). It marks the entry `Cancelled` in one
  transaction (which also takes it off `chat-open`), then abandons the
  committed message, if any: it leaves the outbox and its send record reads
  abandoned, so the same id is never encrypted again. Marking first means a
  `refresh` never reads that abandonment as `NotDelivered`. From the mark
  on, `publish_pending` never sends the text: before sending each text it
  reads its entry, and abandons a `Cancelled` one instead. This covers a
  cancel cut by a crash between the two steps, and a text another thread
  commits after reading the entry as `Queued` before the mark. The check
  treats an entry that reads `NotDelivered` the same way (tracker R-55):
  wherever a session is given up (a conflict resolution, the restart after
  a refusal, a reset, the contact's restart or withdrawal), its texts are
  marked before they are abandoned, and a process death between the two
  steps leaves marked texts in the outbox of a session this device still
  holds; the next round abandons them and sends none. Whether that round
  also completes the step that was cut depends on the step. A
  resolution is completed by no round, only by calling it again. So is a
  reset, unless it left an unconfirmed session of this device's own whose
  first message (the OPEN) is abandoned: that one the next round completes
  before it reads the mailbox ("Reset" above), and the same for the
  restart after a refusal. Otherwise the
  restart after a refusal, and the contact's restart or withdrawal, are
  completed by the round that reaches the message that started the step
  (the refusal, the contact's first message under a new handshake, its
  withdrawal notice), which stays on the relay until it is handled: after
  publishing its outbox, where it abandons the marked texts, the round
  handles that message again. That is the same round, unless its budget
  runs out first (section 7) or the relay dropped the message, which the
  contact then sends again. A round already past `publish_pending`'s check
  may send a cancelled text once more; the Android app cancels on its sync
  thread, between rounds. An error after the mark leaves the entry
  `Cancelled` and the text unsent; calling again completes it.
  `Cancelled` claims nothing about the peer: a copy the relay already
  accepted may still reach it and be accepted there, and its receipt then
  finds the message abandoned, so the entry stays `Cancelled`. If the
  receipt was taken before the cancel (also one that lands while the
  cancel runs), the entry reads `Delivered` (`Cancelled` → `Delivered` is
  the one move out of `Cancelled`). A crash inside a cancel that a receipt
  races can leave such an entry `Cancelled`. A final
  text is returned as it stands, and repeating a cancel is harmless. The
  user can send the text again, as a new message with a new id. The
  peer is told nothing. This device never gives up by itself: a text the
  user does not cancel is retransmitted for as long as the app runs, unless
  the peer names it in a GONE message (section 4).
- **Reading in pages.** Entries are numbered 1, 2, … per contact: each takes
  the next number in the transaction that writes it, and none is deleted.
  `chat_entries_page(peer, before_seq, limit)` returns the `limit` entries
  (1 to 200) before `before_seq`, or the newest ones, oldest first, read by
  number. `chat_entries` still returns the whole history. A number can be
  missing only from a damaged store: every read skips it (a page then walks
  further back, so it still holds up to `limit` entries), while an entry
  that exists but cannot be read is still an error (R-10).
- **What a round reads.** A record per contact, `chat-open:v1`, lists the
  numbers of outgoing entries not yet final (`Queued`, `Pending`,
  `Transmitted`; not `Cancelled`). It changes in the transaction of every entry change that
  adds or removes one. Rounds, sends and the giving up of a session walk it
  instead of the history. A history written before it existed has none; it
  is built once, in one transaction, from the entries. The conversation list
  reads the last entry and the entries after the last one seen (`seen_seq`),
  and of those only until it has counted 100 received ones (`MAX_UNREAD`):
  `unread` then means "100 or more", and the app shows "99+". The app marks a
  conversation seen only when its window holds every unread text; at 100 it
  tells that by `seen_seq`, not by the count.
  Listing a store namespace (the outbox, the inbox, the contacts) searches the
  key index by a range (`list_keys_with_prefix`), so it costs what that
  namespace holds, not what the store does. The outbox and the inbox are one
  namespace each for all contacts.
- **When a round runs (the Android app).** The core runs a round only when
  it is called. The app has one loop (`MessengerService.syncLoop`, shared by
  the open app and the background service): it calls `sync_conversations`,
  waits, and calls it again. After a round that reached the relay the wait
  is one of three fixed values: 1.5 s when the round accepted a message,
  read a receipt or accepted a session (`ACTIVE_DELAY_MS`), on screen and in
  the background alike; otherwise 4 s while the app is on screen
  (`VISIBLE_IDLE_DELAY_MS`) and 30 s while only the background service runs
  the loop (`BACKGROUND_IDLE_DELAY_MS`). After a round with a `network:`
  error the wait is 3 s and doubles with each further one, up to 30 s. A
  signal ends a wait early: an action of the user (such as a text queued or
  cancelled, a session reset, a contact added or deleted, the relay saved
  or cleared), the app coming to the screen or leaving it, and the device's
  default network appearing or going. No wait
  has a random part. So whoever sees this device's connections (the relay,
  an observer of the network) sees a quiet device in the background connect
  with a period of 30 s plus the time its round takes; a shorter interval
  follows a round that took something in, a signal, a failed round or the
  app on screen (INFERRED from the source; not measured on phones, where
  the device's sleep can pause the loop, `android/README.md`). The background
  service also checks every 30 s that the app's notifications are still
  allowed; that check reads the device's settings and makes no network
  request.
- **Not provided.** Push delivery: nothing wakes the application when a
  message reaches the relay (no FCM or other push service). Sync while the
  application is closed exists on Android only as an opt-in foreground
  service, off by default, that runs the open app's rounds and stops with
  the app's process; while it is turned on, a reboot starts it again after
  the first unlock (`android/README.md`, "Background receive"). Unread state across devices; a sender timestamp
  (entries carry the local time they were recorded). The conversation
  screen reads a window of the newest entries
  through `chat_entries_page` and widens it by 50 on "load earlier"
  (`loadWindow` in `android/.../ui/chat/ChatViewModel.kt`), so it no longer
  reads the whole history.

## 9. Verification

| property | test | evidence class |
|---|---|---|
| first contact, identity binding, stranger drop | `tests::network` V1 tests | runtime, local relay over TCP |
| length padding: a text of every length 0–32,647 bytes, a receipt and a GONE of every count, OPEN, a handshake and a refusal each make exactly one of the eight sizes, the smallest that holds it; a longer text refused; non-zero fill, a `len` past the end and a size off the eight refused, for a payload and for a handshake or refusal envelope; `PAYLOAD_V1` read, never sent; over a relay, every stored envelope (handshake, OPEN, texts at both edges of every size, receipts, a refusal) one of the eight sizes, a retransmission stored once, every text arriving byte for byte, a text too long for the largest size refused before the outbox and before its app id is taken; over a relay, a handshake under another contact's sender dropped, handshake and refusal envelopes with a non-zero fill or their old length dropped and deleted with no effect, messages with bad padding (real session keys) discarded without a receipt while the next text arrives, GONE messages stored at 256 to 16384 bytes; a message envelope of no listed size dropped before decryption, and a record given to `receive_message` read with no size rule | `network::wire` tests (`every_message_and_envelope_is_a_bucket_long`, `padded_bytes_are_decoded_strictly`, `payload_v1_is_still_read_and_never_sent`), `tests::padding` (with `an_envelope_that_is_not_a_bucket_long_is_dropped_before_decryption`, `a_message_given_to_receive_message_has_no_size_rule`) | unit; runtime, local relay over TCP |
| a SEND of new bytes and a SEND of bytes still stored get the same answer, byte for byte (the one byte OK, frame `00 00 00 01 00`), in memory and with a database, over TCP and over TLS; a stranger resending junk before and after the owner's round (which deletes it) gets the same bytes both times; a SEND of stored bytes waits for a database commit as a new one does (refused, unanswered, by a database that refuses writes) and leaves the stored row unchanged; stored bytes are found through the per-mailbox SHA-256 index, which follows every SEND, DELETE, expiry and restart | `relay` `server::tests::a_new_and_a_duplicate_send_get_byte_identical_answers`, `tests::a_new_and_a_duplicate_send_get_the_same_frame_over_tcp`, `v2_tests::resending_junk_does_not_show_whether_the_owner_has_synced`, `server::tests::a_change_that_cannot_be_stored_is_neither_answered_nor_made`, `disk::tests::rewriting_an_envelope_commits_and_changes_nothing`, `server::tests::a_duplicate_is_found_through_the_digest_index`, `server::tests::the_digest_index_follows_every_change`; answer times: `tests::send_answer_times_still_stored_versus_deleted`, `tests::send_answer_times_new_versus_duplicate` (ignored by default; print, assert nothing about time) | unit; runtime, local relay over TCP and over TLS; timing measured on loopback only |
| relay sequence numbers (tracker R-33): a new envelope's number is the origin plus the monotonic microseconds since the start, or one above the last within one microsecond and when the time read is behind, with and without a database, so numbers never repeat or go back; the wall clock stepping back and forward during a run moves no number; each relay without a database draws its own origin in 2^52 to 2^53 µs, and its numbers lie there, more than a year from the wall clock's microseconds; four origins drawn back to back differ pairwise by more than 1000 times the time the draws took; with a database a restart goes on from the stored next number plus the time since (no new draw), also after every envelope was deleted, and from a stored number above the range in time, not one by one; a database numbered by a counter from 1 or by the wall clock goes on at a random point of the range, above its numbers; a time at the end of the range is answered FULL and stores nothing; the gap between two numbers of one mailbox is the time between its two SENDs whatever others stored in between (0 to 999 envelopes a microsecond apart, or 100 in one microsecond); the resolution is a microsecond (pairs of SENDs some 300 µs apart get numbers neither consecutive nor a whole number of milliseconds apart) | `relay` `server::tests::numbers_follow_the_clock_and_only_grow`, `server::tests::a_wall_clock_step_while_running_changes_no_number`, `server::tests::numbers_count_from_a_random_origin_not_the_wall_clock`, `server::tests::origins_drawn_back_to_back_are_unrelated`, `server::tests::a_restart_goes_on_from_the_stored_number_in_time`, `server::tests::a_database_from_an_earlier_build_goes_on_upwards`, `server::tests::another_users_traffic_does_not_show_in_the_gap_between_own_numbers`, `server::tests::numbers_have_microsecond_resolution`, `server::tests::sequence_numbers_never_wrap` | unit, with clocks the test sets; runtime, local relay over TCP with the real clocks; bursts measured once on loopback (section 3); the clock-rate fingerprint inferred, not measured |
| a message longer than the relay stores (R-26): the raw `send_message` refuses a plaintext over 32,647 bytes and commits nothing; a stored text the relay would refuse (70 KiB) is given up unsent, reads `Abandoned`, and the text after it reaches the peer in the same round; a stored 2 MiB message no longer ends the round, and a text from another contact is received in it; a stored text whose envelope is exactly 64 KiB is still sent and stored, one byte more is given up | `tests::overlong_outbox` | runtime, local relay over TCP |
| relay mailboxes in memory (tracker R-60): a SEND refused as too large, by the relay-wide cap (10,000 to new keys) or for want of a sequence number adds no mailbox, nor does one whose commit fails; a mailbox emptied by DELETE, by expiry on FETCH, FETCH_AFTER or a SEND then refused, or by the relay-wide sweep is removed, one still holding an envelope stays, and one removed comes back with its next envelope | `relay` `server::tests::a_refused_send_adds_no_mailbox`, `server::tests::a_mailbox_whose_last_envelope_goes_is_removed`, `server::tests::sequence_numbers_never_wrap`, `server::tests::a_change_that_cannot_be_stored_is_neither_answered_nor_made`, `server::tests::at_the_cap_expired_envelopes_of_every_mailbox_are_dropped` | unit |
| what the relay-wide cap counts: an envelope's bytes, its cost and its mailbox's, so envelopes of 0, 1 and 37 bytes to a key each are refused once their costs reach the cap, a mailbox counts once, a DELETE gives the room back, and a restart counts what it loads; the memory that stored envelopes take, measured for one to 4096 envelopes in a mailbox, for mailboxes filled and then emptied to a part, also after many removals and new envelopes in turn, and for the map of mailboxes after most or all but one of them are gone, is never more than what is counted in the cases measured | `relay` `server::tests::the_cap_counts_the_cost_of_small_envelopes_and_of_their_mailboxes`, `server::tests::a_mailbox_counts_once_however_many_envelopes_it_holds`, `server::tests::a_mailbox_emptied_to_one_envelope_keeps_no_room_for_the_rest`, `tests::a_restarted_relay_counts_the_costs_of_what_it_loaded`, `tests/memory.rs` | unit; runtime, local relay over TCP |
| how long a connection may hold its place: a TLS hello and a request sent a byte at a time are cut off at the deadline of the whole step, a V2 connection without a valid AUTH (asking for bundles, idle, or refused) at `auth_timeout`, one that stops asking after AUTH at `request_timeout`; one that goes on asking is served past both | `relay` `v2_tests::a_trickled_handshake_is_closed_at_the_deadline`, `v2_tests::a_connection_without_auth_is_closed_at_its_deadline`, `v2_tests::an_authenticated_connection_is_closed_when_a_request_takes_too_long`, `tests::a_trickled_request_is_closed_at_its_deadline`, `server::tests::a_connection_reads_and_writes_only_until_its_deadline` | runtime, local relay over TCP and TLS, scaled times |
| a DELETE of 4096 numbers is handled, one of 4097 refused with TOO_LARGE, deleting nothing from memory or the database | `relay` `server::tests::a_delete_names_at_most_as_many_envelopes_as_a_mailbox_holds`, `tests::a_v1_relay_takes_long_frames_from_a_fresh_connection` | unit; runtime, local relay over TCP |
| relay-wide expiry (tracker R-54): when a SEND to a mailbox that is not full would pass the relay-wide cap, the envelopes past the TTL of every mailbox are dropped, with their bytes and their rows in the database, and the SEND is stored; no sweep below or at the cap or for a SEND to a full mailbox; at most one sweep per minute, also when it finds nothing expired; a restart does not load the dropped envelopes again | `relay` `server::tests::at_the_cap_expired_envelopes_of_every_mailbox_are_dropped`, `server::tests::the_sweep_runs_at_most_once_per_interval`, `server::tests::a_sweep_that_finds_nothing_expired_still_uses_the_interval`, `tests::expired_envelopes_nobody_reads_free_the_relay_wide_cap`, `disk::tests::delete_rows_deletes_exactly_the_named_rows` | unit; runtime, local relay over TCP |
| what a sender at its cap sees of a recipient's rounds (tracker R-93): its answers do not change at the DELETE, nor for the envelope sent again; they are the same whether or when the owner fetches or deletes until a mark, also as envelopes expire; over several periods they do not depend on when in its period a round is, with new and resent envelopes spaced through each period and with restarts; room kept counts once, for each recipient, resumes the envelope's time, and leaves the database and its log when it comes back; the marks lie a day apart, away from midnight, and stay across a restart; a database of an earlier build gets what it lacks, one that is refused is not changed | `relay` `server::tests::a_sender_at_its_cap_does_not_see_when_its_envelope_is_deleted`, `server::tests::a_senders_answers_do_not_depend_on_the_owners_rounds`, `server::tests::the_time_of_a_round_within_its_period_does_not_show`, `server::tests::room_waits_for_the_second_mark_after_the_last_send_across_a_restart`, `server::tests::bytes_sent_again_after_a_deletion_count_once_and_keep_their_time`, `server::tests::room_given_back_leaves_the_database`, `server::tests::the_daily_marks_are_a_day_apart_and_not_at_midnight`, `v2_tests::the_daily_marks_and_older_databases_across_a_restart`, `v2_tests::a_refused_older_database_is_left_as_it_was` | unit; runtime, local relay over TLS |
| what one sender may hold on a V2 relay (tracker R-54): its stored envelopes count their bytes and both costs each, whatever mailboxes they are in; past the cap a SEND of new bytes is FULL for that sender only, adds no mailbox and counts no sender, while bytes already stored are answered OK; a deleted envelope's room comes back at the second daily mark after it was last sent, or the first after the DELETE if that is later, an expired one's at a sweep, and a sender with neither envelopes nor room kept is no longer held; at the cap the expired envelopes of every mailbox are dropped first; the relay-wide cap counts each sender that holds an envelope; a V1 relay counts none; over TLS with a database, the cap holds across recipients and a restart | `relay` `server::tests::a_sender_holds_no_more_than_its_cap_whatever_the_recipients`, `server::tests::a_senders_envelope_counts_its_bytes_and_both_costs`, `server::tests::at_a_senders_cap_its_expired_envelopes_are_dropped`, `server::tests::an_expired_envelope_no_longer_counts_for_its_sender`, `server::tests::the_cap_counts_each_sender_that_holds_an_envelope`, `server::tests::without_authenticated_senders_no_sender_is_counted`, `v2_tests::a_senders_cap_holds_across_recipients_and_a_restart` | unit; runtime, local relay over TLS |
| the bundles together stay under their cap (tracker R-43): a PUT_BUNDLE past it is stored and the bundles put longest ago are dropped, as many as it takes and never the putter's own; putting the stored bundle again counts as a put; a replaced bundle counts once; a dropped bundle leaves the database in the same commit, a restart loads the rest in the order first stored, and a start with a lower cap drops the first stored; the memory stored bundles take is no more than is counted for them | `relay` `server::tests::past_the_bundle_cap_the_bundles_put_longest_ago_go`, `server::tests::a_larger_bundle_of_the_owner_put_longest_ago_drops_anothers`, `server::tests::dropped_bundles_leave_the_database_and_a_lower_cap_drops_at_the_start`, `server::tests::a_put_that_cannot_be_stored_drops_no_bundle`, `server::tests::the_maps_of_senders_and_bundles_give_back_room`, `disk::tests::bundles_are_dropped_with_the_put_and_loaded_in_the_order_stored`, `tests/memory.rs` | unit; a debug build on Linux x86-64, allocator bytes |
| a cap for one sender, for the bundles or for all mailboxes that could not hold one of the largest size starts nothing, in the library and in the binary, which names the setting | `relay` `server::tests::caps_too_small_for_one_envelope_or_one_bundle_are_refused`, `tests/binary.rs` `caps_below_their_least_values_are_refused_by_name` | unit; the binary run on loopback |
| connections are counted per IPv4 address, also one that arrives IPv4-mapped, and per IPv6 /64: addresses of one /64 share the limit, another /64 has its own | `relay` `server::tests::a_connection_counts_under_its_ipv4_address_or_its_ipv6_network`, `server::tests::the_addresses_of_one_ipv6_network_share_the_address_limit` | unit (the counting; no IPv6 connection is made) |
| with a database, the write-ahead log holds nothing of an envelope once its DELETE is answered, once it expired in a mailbox that was fetched from and once the relay-wide sweep dropped it, while one still stored stays; before the log is cut it still holds a deleted envelope; a deletion that names nothing stored cuts nothing; a start takes expired envelopes, and what a killed relay had deleted, out of a log left behind; a cut that another reader of the file blocks fails at once, leaves the deletion standing and is tried again only later | `relay` `server::tests::a_deleted_or_expired_envelope_is_cut_from_the_log`, `disk::tests::a_deleted_envelope_is_cut_from_the_log`, `disk::tests::a_deletion_of_nothing_does_not_cut_the_log`, `disk::tests::loading_and_a_cut_take_expired_and_deleted_envelopes_out_of_a_log_left_behind`, `server::tests::a_start_cuts_the_log_a_killed_relay_left`, `disk::tests::a_cut_another_reader_blocks_fails_at_once_and_is_tried_again_later` | unit, on files of a few rows (the files' bytes are searched; the disk's free blocks are not; a larger database file can keep copies, section 3) |
| before a V2 connection's AUTH is accepted (none, or a refused one), a frame longer than AUTH's 65 bytes is read at most 4 KiB at a time, not whole: the largest SEND, PUT_BUNDLE and DELETE are answered as when they were read whole (UNAUTHORIZED, or BAD_REQUEST for a frame that does not decode), the next request is read where it starts, the one AUTH is still accepted, and after it the same SEND is read whole and stored; a frame announcing more than 1 MiB closes the connection unanswered, before AUTH, after it and on V1; a V1 connection reads every frame whole; the app's first contact, bundle and largest text work both ways over V2 (tracker R-59) | `relay` `server::tests::without_a_valid_auth_a_long_frame_is_refused_unread`, `server::tests::a_frame_refused_unread_gets_the_answer_it_got_when_read_whole`, `server::tests::a_frame_announcing_more_than_max_frame_closes_the_connection`, `server::tests::after_a_valid_auth_long_frames_are_read_whole_and_handled`, `server::tests::a_v1_connection_reads_every_frame_whole`, `server::tests::the_frame_limit_before_auth_is_the_length_of_auth`, `v2_tests::long_frames_before_auth_are_refused_and_the_connection_goes_on`, `tests::a_v1_relay_takes_long_frames_from_a_fresh_connection`; `mobile-ffi` `tests::relay_v2::the_app_works_with_the_frame_limit_before_auth` | unit; runtime, local relay over TCP and TLS |
| the V2 relay stores a SEND only from a connection authenticated as the envelope's sender: none without AUTH, none naming another key or too short to name one, none after a wrong AUTH, and a refused SEND is answered UNAUTHORIZED, not FULL (tracker R-9) | `relay` `v2_tests::a_send_is_stored_only_for_an_envelope_naming_the_authenticated_owner`, `v2_tests::without_auth_only_get_bundle_is_answered` | runtime, local V2 relay over TLS |
| the app over a V2 relay: first contact, texts both ways, receipts; neither a connection without AUTH nor a third device (as itself, or claiming the owner's key) can read, delete or publish another device's mailbox or bundle (the reading half of R-9; how full a mailbox is stays visible); a forged message or handshake naming a pinned contact is refused by the relay, with or without the forger's own AUTH, and only the forger's own envelope is stored (R-9); a wrong TLS pin, a refused AUTH, a low-order auth key and a malformed connection string end the round with a network error and change nothing on the relay; a malformed V2 string is never tried as V1 | `tests::relay_v2` | runtime, local V2 relay over TLS |
| which relay a build accepts: V2 strings everywhere, `host:port` in debug builds only | `RelayRulesTest` (Android JVM unit test) | unit |
| which development (V1) address the core tries: well-formed `host:port` only (DNS labels in any case, final dots, bracketed IPv6); a malformed one (whitespace, a second `:`, brackets around a name, an empty label or one starting or ending with `-`, non-ASCII, a bad port) refused before any connection, Tor and the direct path never asked; a Tor start that panics fails like any failed start, and nothing starts within the 60 s pause after it | `network::tests::a_development_relay_address_is_tried_only_when_well_formed`, `tests::relay_onion::a_malformed_development_address_is_tried_on_no_path`, `network::tor::tests::a_start_that_panics_fails_and_pauses_like_any_failed_start` | unit; runtime with Tor and TCP stand-ins |
| a handshake alone is not a session; its first message creates it; a recorded handshake does not block simultaneous initiation | `tests::responder` | runtime, local relay over TCP |
| both directions, restarts, consistent histories | `both_directions_and_both_histories_survive_restarts` | runtime |
| offline recipient | `messages_to_an_offline_recipient_wait_on_the_relay` | runtime |
| kept envelopes never hide later ones: prefixes of 0–4095 entries, large envelopes, handshakes behind or after the prefix, mixed kept and deleted, deletes, appends and expiry between pages, a mailbox that never runs dry, a relay that breaks paging, lost answers, a stopped relay, process death between pages | `tests::mailbox_scan`; relay paging and the refusal of a capacity above 4096 in `crates/relay` tests | runtime, local relay over TCP; process crash |
| relay outage; broken SEND/FETCH/DELETE/receipt | `a_relay_outage…`, `broken_connections_at_each_step…` (TCP proxy) | runtime; faults injected at the socket |
| one recipient's full mailbox: the round goes on for everyone else, the wait and its doubling, order of the waiting texts, a refused receipt | `tests::send_refusal` | runtime, local relay holding 8 envelopes per mailbox; waits scaled down |
| process death at each boundary | `tests::network_crash` (child `abort()`) | process crash |
| request deadline against a trickling relay; round budget on a slow relay with every text received once; a cut round continuing past a page of kept envelopes; backoff to the cap | `tests::net_limits`, `relay` client tests | runtime, local sockets; time scaled down in tests |
| a `sync_conversations` round has one budget as a whole: past it, no session start, no switch-wait fetch and no second `sync`, the budget line once, nothing lost (the next rounds start the sessions and deliver every text once); a start that ends past it is the round's last relay work; a second `sync` that starts in time ends with the round's budget; over a slow relay with eight starts due, the round opens connections only for the starts its budget leaves room for (at most five, not ten); a round whose first `sync` runs out reports the budget line once; the wait for an onion connection does not use the budget up (tracker R-67); a refusal read past the budget gives the session up and leaves the new start to the next round; a page of costly envelopes is cut within the page and finished by the next rounds, every text once | `tests::net_limits::a_conversation_round_past_its_budget_starts_nothing_and_the_next_rounds_do`, `tests::contact_cost::a_refusal_read_past_the_budget_leaves_the_new_start_to_the_next_round`, `tests::contact_cost::a_page_of_costly_envelopes_is_cut_and_the_next_rounds_finish_it`, `tests::net_limits::a_start_that_ends_past_the_budget_is_the_rounds_last_relay_work`, `tests::net_limits::the_second_sync_of_a_round_ends_with_the_rounds_budget`, `tests::net_limits::a_slow_relay_cannot_stretch_a_conversation_round_by_its_contacts`, `tests::net_limits::a_round_that_runs_out_in_its_first_sync_reports_the_budget_line_once`, `tests::switch::past_the_round_budget_the_switch_wait_fetches_nothing`, `tests::relay_onion::the_wait_for_an_onion_connection_does_not_use_up_a_conversation_rounds_budget` | runtime, local relay; time scaled down in tests |
| what repeats cost their recipient (tracker R-37): one receipt for 256 of 300 texts that arrive again in one round and one for the rest a minute later; a text, and messages of an unknown chain, that arrive again every minute for two hours answered 8 times each, at the waits of section 5; a new message, also one read with a far skip, starting the waits again at a minute; the waits gone with the session; repeats in both directions answered no more often than one way; a message that arrives between two answers named by the next; the notes bounded, kept by no failed round and gone with the session; what a round found kept when the store cannot be read as it is noted, as section 5 says, and not answered on another session; a clock set back not making a wait longer | `tests::repeats` | runtime, local relay over TCP; the minute set by a test aid |
| what one contact can draw (tracker R-97, R-98): texts sent one at a time, OPENs and rekey payloads, repeats and rekey offers, each answered only within the room; a contact that refuses every handshake drawing nine starts and no more, and getting the text once it stops; a start after a reset or a withdrawal waiting for the room, also across a restart, and holding no other contact back; a receipt of 256 without room; what waits receipted later, across a restart and with the chat read, shown once; rounds that all fail; two days of spending as fast as the room grows; repeats leaving room for new receipts; a message receipted meanwhile left out | `tests::answer_room` | runtime, local V1 relay over TCP; the room's clock set by a test aid; the cap itself not filled |
| replay, reorder, malformed, forged and cross-session receipts, replayed handshake, lost receipt, a replayed receipt not answered | `tests::network` V6 tests | runtime |
| what a device keeps after it accepts a first contact (identity, signed prekey, prekey record) does not decrypt its first message again, and the session no longer uses the signed prekey; every confirmation of an own session replaces the one-time prekey in the confirming transaction, and nothing else does, and nothing is written if a record the replacement read changed before the commit (tracker R-6) | `what_a_device_keeps_after_a_first_contact_does_not_read_it_again`, `a_one_time_prekey_read_beside_a_session_that_wins_is_replaced`, `a_confirmation_of_an_own_session_replaces_the_prekey_and_nothing_else_does`; `core_protocol` `messaging::tests::beside`; the conflict test of `tests::chat` | runtime, in process; local relay over TCP |
| signed-prekey rotation (tracker R-6): rotation at the start of a round, before the mailbox is read; no handshake read in a round whose PUT or whose record of the relay's acceptance failed (a rotation committed before the failure stays); a handshake built before one rotation answered under the previous key, one two rotations later refused (reason 3) and made again, its text `NotDelivered`; a restart under the previous key replacing the session and one past its grace refused and made again; a rotation whose publication failed still answering the bundle the relay kept serving after any absence; a late copy of the accepted handshake not refused after rotation; a copied store replacing a session only while its signed prekey is held, and at most once (also under its previous key); a store from an older build rotated at its first round, with and without the mark of option B; process deaths after the rotation and after the PUT rotating once; the rule ((E), (T) in both clock directions for keys of different ages, an unpublished key never aging), the record (V3, V2 read, strict parsing), every one-time-prekey writer dropping the previous key, the previous key answering only with its one-time prekey (also beside a session), two instances on one database creating and rotating once while the other holds its transaction | `tests::spk_rotation`, `tests::prekey_record`, `tests::legacy_upgrade::a_v2_prekey_record_is_rotated_on_the_first_round`, `tests::network_crash::a_device_killed_around_a_rotation_rotates_once_and_answers_the_served_bundle` | runtime, local relay over TCP; real process deaths; unit; two instances on one database stand in for two processes; device clocks not tested |
| a reset replaces the session on both devices (texts committed to the old one `NotDelivered` on each, the contact told), also when an old-session text arrives in the same round, and ends the dead end of a false conflict; a restart whose one-time prekey another first contact consumed, or a confirmation replaced, is refused and made again; a late copy of the handshake a session came from is not refused, also when the relay replaced its ephemeral key with another encoding of the same keys; an unreadable `hsacc:` record stops no round and is written again; a receipt read in the round of a restart still delivers; a reset of an unreadable session changes nothing; a store from before option B replaces its one-time prekey once; a text sent while a reset gives the session up is given up with it; a forged restart and a replay of a handshake older than the session replace nothing; both users resetting at once is the conflict, resolved by the greater key; a contact's second restart within ten minutes not accepted, consuming no one-time prekey, another contact's first contact accepted meanwhile, and the restart accepted once the interval is over; a withdrawal with a new handshake behind it replacing the session at once when it is the contact's first in ten minutes, and otherwise not getting around that, nor a restart after a withdrawal; reset rules; process death at each new step on both devices (option B) | `tests::restart`; `tests::a_handshake_is_known_in_every_encoding_of_its_keys`; `core_protocol` `messaging::tests::beside::a_handshake_beside_an_established_session_is_kept_until_the_session_is_retired` | runtime, local relay over TCP; process crash |
| a gap of more than `MAX_SKIP` in one chain (texts given up after they were encrypted, or lost on the relay) is crossed with a far skip and both directions go on; a far skip only after the wait without accepting a message and not in a pass that accepted one; a rotated mailbox and a lost start sent again later deliver every text; one far try per session per round, a far message without a try deleted and read when sent again, nothing kept on the relay; at most four tries per round over six sessions; the wait kept per chain (a forged key starts no genuine wait), counted from the chain's first arrival, the chain seen least recently dropped first, a session judged once per pass also when the round is full, and the waits forgotten when the contact is deleted; the wait kept in the store across a restart, deleted once a message is accepted, with the contact and on a reset; the record's layout and strict parsing, a record that does not parse read as none and replaced, a clock set back before a chain's first sighting starting its wait again, the last sighting stored at most once a minute (counted) while dropping follows the exact one, a write that failed asked for again (unit, sightings only); a far try that fails other than by not decrypting, and a message read with one that fails to settle, each reported with the pass going on; a lost text from before the kept keys of the current chain named back in a GONE message; in the ratchet, the gap in the current chain, in the chain being left and in both at once, the last `MAX_SKIP` keys kept, `MAX_FAR_SKIP` and no further, a forged far message changing nothing, no key left behind, no far skip past `MAX_RESUMABLE_NR`; a gap beyond `MAX_FAR_SKIP` refused on every arrival, and a reset on either device ending that stop (the chain moved on in a copy of the session record); a recipient killed after the relay deleted a far message and before its far pass, reading it once when it comes again | `tests::far_skip`; `network::tests` (the far-wait record and sightings); `core_crypto::ratchet` (`a_far_skip_*`, `a_forged_far_message_changes_nothing`, `a_stored_key_needs_no_far_skip`, `no_temporary_key_outlives_a_far_skip`), `ratchet::checkpoint` (`a_far_skip_never_moves_nr_past_the_resumable_limit`) | runtime, local relay over TCP; unit |
| a message whose key was evicted is named back in a GONE message and the text is abandoned (`NotDelivered` in the history), also when it arrives after the ratchet turned, on a chain the recipient left (the last 32 are remembered, from `RATCHET_STATE_V2`) or no longer knows (33 turns later, on its second arrival; not before the session received from the contact, not a far message in its wait; at most 256 first arrivals noted per session, the oldest pushed out); a GONE lost on the relay is sent again when the text is repeated, not again within the minute, and once more a minute later (the minute set by a test aid); ids the sender has not pending as a text (unknown, delivered, not a text) change nothing; altered copies that only look late draw one GONE per round; a failed round keeps nothing to name; a text found before the first message of the contact's new session is not named on that session, and arrives | `tests::beyond_recall`, `tests::far_skip::a_far_message_in_its_wait_draws_no_gone`, `tests::restart::a_text_found_beyond_recall_before_a_restart_is_not_named_on_the_new_session`; `core_crypto::ratchet` (`a_position_whose_key_is_gone_is_beyond_recall`, `a_late_message_of_an_earlier_chain_whose_key_is_gone_is_beyond_recall`, `a_header_of_a_forgotten_chain_is_named`, `a_checkpoint_written_by_the_previous_implementation_round_trips_byte_for_byte`), `ratchet::checkpoint` (`earlier_chains_round_trip_and_their_rules_are_enforced`) | runtime, local relay over TCP; unit |
| two OS processes | `a_peer_in_another_process_answers_over_the_relay` | runtime |
| a relay at an onion address (V2; V1 also in upper case and with one or two final dots): every connection goes only through the onion path, to exactly the address as given, and gets the 60 s request deadline; without Tor every operation fails with Tor's error and the direct path is never asked; a relay at an ordinary address goes only the direct way with 30 s, and never asks for Tor | `tests::relay_onion` | runtime, local V2 and V1 relays; Tor and TCP stand-ins that record each address |
| the process's Tor client: started once and shared; a failed start `Failed`, and within 60 s every call fails at once with its error, starting nothing; a caller that waits on a failing start does not start another; `tor_state()` answers `Starting` at once during a start; a start that panics leaves `Failed`; `NeedsUpdate` its own state and text, and within the pause every call fails at once with it; the process's client pauses 60 s; the Tor connector waits 60 s for a stream (longer if the connection's timeout is) and passes every call on to the stream (reads, writes, flushes, every read and write timeout); opening a core installs ring and names `tor/` next to the store; onion names told apart; the isolation group of each connector | `network::tor::tests`, `core-transport` `connector::tests::each_connector_has_an_isolation_group_of_its_own` | unit, stand-ins for the Tor client and its stream; no real Tor |
| what Settings says about the route: the core's onion rule written again in Kotlin, on the core's host cases and more (V2; V1 in any case, with final dots, brackets, more labels, a second ':'; non-ASCII look-alikes not onion); the direct label for an ordinary relay whatever Tor's state; through Tor with each state's own text, and alone before the first read | `RelayRulesTest.onlyARelayAtAnOnionAddressGoesThroughTor`, `RouteTextTest`; `TwoDeviceMessengerTest.switchesToTheEncryptedRelay` (the direct label on the screen) | JVM unit; emulator for the direct label only; no screen test with an onion relay |
| Android app ↔ host peer through a relay | `NetworkMessagingInstrumentationTest` on the emulator | Android runtime (emulator + host) |
| plaintext never reaches the relay | relay canary in every test | runtime |
| conversation history, states, repeats, replays, forged bundle, conflict | `tests::chat` | runtime |
| two contacts with one session handle (the tests cut the handle to no bits): a card that shares a pinned contact's handle is refused and nothing pinned; with two such contacts pinned by an earlier build, `send_text`, `received_texts`, `mark_read` and `undelivered` for the one without the session answer `NoSession` and commit or mark nothing on the other's session, `start_session` answers `SessionIdCollision` without asking the relay, a chat text stays queued and the round reports why, nothing of the other's session reaches its mailbox, the other's texts enter the other's conversation only; a reset, a resolved conflict, a refusal and a withdrawal notice in its name leave the other's session; a withdrawal owed to it is sent; its handshake is dropped and its first message waits on the relay, not read under the other's session; deleting it removes its card and history and leaves the other's session, what is stored under the handle and what this process notes for it; a contact whose handle record cannot be read can be deleted, which ends the errors the record causes in every round; deleting the contact that holds the handle frees it | `tests::shared_handle`, `tests::delete_contact`; `core-protocol` `messaging::tests::lifecycle::forgetting_a_peer_leaves_a_handle_that_belongs_to_another_peer` | runtime, local relay over TCP; unit |
| a conflict raised only by an authenticated first message (R-13 option A): a forged handshake and first message beside an own session raise nothing, in both key orders; a genuine simultaneous start is flagged only once its first message authenticates and resolves as before, in both key orders; an unanswerable handshake beside an own session is refused; the record beside goes on confirmation, removal and deletion; stores from earlier builds (the old conflict flag, a stale record beside an established session); process death after recording and after flagging; the dead end of a resolved false conflict where the contact drops the withdrawal (as a build without it does), and its way out | `tests::false_conflict`, `tests::delete_contact` | runtime, local relay over TCP; process crash |
| the withdrawal notice of D1 (section 6, reason 5): the dead end of seed 2729 scripted, both established after it with a text each way; five of the ten dead-end seeds of the long test with their shortest event lists; a notice the relay lost sent again; a notice before the session it names (seed 3103) dropped and sent again; a replayed notice, also after a later reset, changes nothing; forged notices (another handshake, another key's tag, a third contact's, a stranger's) change nothing; a notice and a refusal do not open as each other (reason byte flipped either way, returned to its sender), a notice naming the receiver's own session and refusals naming a responder session's handshake give nothing up; a receiver that drops notices (a build without them) stays in the dead end until a reset on either device; a late copy of the contact's given-up session, accepted after the resolve, does not stop the notice; a reset on the waiting device stops it, with no conflict; two given-up sessions held crosswise (the notice withheld) still need a reset; the record goes with the contact; process death after recording, at each step of giving the session up on both devices, and after sending; a reset cut off once the session's OPEN was abandoned, beside the contact's own start: completed by the next round, or by a second call, also under a recorded conflict; not completed when the OPEN is still there, once the contact confirmed the session, nor for a cut-off resolution or one running meanwhile on another thread; completed also when the contact had accepted the session, who is then told of the restart; a damaged record beside an unconfirmed session stops no round | `tests::dead_end`, `tests::needs_update` (`refusal_reasons_4_and_5_open_and_0_and_6_do_not`); `docs/withdrawal-notice-proverif/` | runtime, local relay over TCP; process crash; symbolic model |
| first contact to an offline recipient: 2, 3 and 5 contenders, both key orders, a conflict after a refusal; refusal limits; a refusal lost on the relay, sent again after the interval; forged, foreign, mismatched, swapped-role, replayed and late refusals; an elicited refusal the initiator can make alone and a third party cannot check; a refusal the relay refuses or whose connection breaks, sent later; process death at each restart step | `tests::first_contact` | runtime, local relay over TCP; process crash |
| a contact on another build: a bundle or handshake of version 1, 2 or 4, or of another suite, unsupported at lengths 204, 205, 300, 1773, 2048 (84, 85, 200, 1652, 2048), too short to carry a version invalid, a version-3 one of every other length tried invalid (bundles of 2 to 1,800 bytes, handshakes of 2 to 1,700); a kind-1 envelope of 256 or 512 bytes with another header set apart whole, whatever its fill, one of no listed size dropped, one with the supported header and a bad length or fill dropped; reason 4 opens (and 5, the withdrawal notice), reasons 0, 6 and 255 do not; a pinned contact's handshake of version 1, 2 or 4 draws exactly one refusal of reason 4 naming the whole padded body, with the note, a second within the interval none, one after it another; a stranger's draws none and no note; the note written only with a refusal; over a V2 relay only the contact authenticated as itself stores one, a third party or an unauthenticated connection is refused (`Unauthorized`) and nothing answers; beside an established session the refusal is still sent, the session survives on both sides and the note is cleared in the same round; the initiator acts on reason 4 only if its tag checks and it names the whole padded body of its own handshake (not the bare handshake's hash), and on reasons 1 to 3 never by that hash, restarts once, a replay changes nothing; a restart, and a round, against a bundle of version 1, 2 or 4 leave the text `Queued` with the note ("they have to update it" for 1 and 2, "update this app" for 4), cleared once a supported bundle is served and the text delivered | `tests::version_is_checked_before_length`, `tests::handshake_of_any_other_length_is_rejected`, `network::wire` tests (`a_handshake_of_another_version_is_set_apart_whole`), `tests::needs_update` | unit; runtime, local relay over TCP |
| the rekey over a relay (section 4a): an offer, its answer and the switch made by rounds alone; an offer due by the message count (made within 50 messages, not before the 40th; the exact 49/50 threshold is pinned in `core-crypto`) or after 7 days in either clock direction, not a second before; the newest offer replacing the pending one; GONE abandoning an offer or an answer carrier and nothing else; a carrier the state no longer needs leaving the outbox without a receipt; no carrier on a session that has not received, nor on a held session until the contact confirms it; an outstanding offer not made again in a round cut short; the overdue note set after three unanswered offers with the contact heard, cleared by an answer, shown on a phone that syncs once a day and kept on a day the contact is silent; the note once an offer never made again, in rounds all cut short, is two days old, gone again after an honest backlog is read, also at the third offer; the note when every round breaks and no offer is made, eight days after the start; no note from rounds that read nothing; the note gone in the round whose second `sync` makes the offer; a note the clock set gone with the offer a plain `sync` makes and not back with the fourth one (R-96), one the count set kept through an offer of another process and of a round that read the state before; an offer made though the conversation's record cannot be read; a restart by the contact giving up a pending carrier; a REKEY payload without a control block answered and changing nothing; a repeated carrier answered at most once a minute; the carrier ids reserved; a process death right after a carrier's commit losing nothing; carriers 2,048 bytes | `tests::rekey` (26 tests); `core_crypto::ratchet` `rekey_tests::an_offer_is_due_at_50_messages_and_not_at_49` | runtime, local relay over TCP; real process deaths for the crash test |
| the switch to version 3 (section 10): what it deletes and keeps, on fixtures written by the version-2 and version-1 builds' own code; sends and receives before its marker refused; a switch stopped before its marker run again with the same end; the first round publishing a version-3 bundle from a fresh prekey record; texts not delivered given up; one device starting one session after it, and the wait expiring a day after the contact is seen updated; a version-2 session record not loaded; a failed read of a card stopping it before any change | `tests::switch` | runtime, local relay over TCP; stores from real older builds' code, not from devices |
| refusal tag: both parties compute it, third parties cannot; bound to both keys, the roles and every field byte; low-order keys; byte-for-byte vector computed independently with Python `cryptography` | `core_crypto::refusal_mac` tests | unit; known answer |
| history pages (sizes 1, 7, 200, new entries while paging), the open-entry record against a full scan (random steps, a history from before the record, a conflict), process death after its writes | `tests::history_paging` | runtime; process crash |
| what a text costs on the relay (section 7, "What a round sends before it reads"): a text whose receipt waits in the mailbox is not sent again before the round reads it, so one text and one receipt are stored and the contact sees no duplicate; the same with a wait of 3 s and a pause of 3.1 s; a round sooner than the wait sends nothing again; a dialogue of 20 texts each way with every round past the wait stores the least (84 envelopes: 40 texts, 2 rekey carriers, a receipt for each), no duplicate, one rekey completed on both sides | `tests::resend_cost` | runtime, local relay over TCP, test devices; the app's pace and phones not run |
| what the order of a round's sends keeps (section 7): what was never sent goes before the read, also when the read fails or the budget cuts the round short; after a restart everything pending goes before the read; a repeat still goes when every round fails at its first send or at its read, or is cut short by its budget; a handshake and its OPEN go in the same publishing | `tests::round_order` | runtime, local relay over TCP, test devices; a mailbox kept full is stood in for by a read slowed past a scaled budget |
| the contacts take turns in what a round sends (section 7): with more texts waiting for one contact than a round's budget sends, a new text, a receipt, a repeat and what was never sent still go to the contacts after it; the order after a cut at the contact that started, after a cut at one reached later, after an error, and after the contact whose turn it was is deleted | `tests::publish_turns` | runtime, local relay over TCP, test devices; a scaled budget (300 ms) and sends slowed by a proxy; real send times over Tor or on a phone not measured |
| process death while sending from or receiving into the history | `tests::network_crash` (`chat_*` points) | process crash |
| cancelling a text: queued, pending and transmitted texts, a copy already on the relay that still arrives, a receipt taken before the cancel, refusals, a restart, sending again; process death between marking and abandoning | `tests::cancel_text`; `tests::network_crash` (`cancel_*` points) | runtime, local relay over TCP; process crash |
