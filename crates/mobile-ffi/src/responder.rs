//! The responder side of a first contact (version 3): whether a handshake
//! can be answered, the session it yields, and accepting its first message.

use super::*;

/// Whether this device can answer `handshake` from its prekey `record` (the
/// table on `establish_session_responder`), and under which pair. Consumes
/// nothing.
///
/// The current pair is preferred when both would match (a collision of the
/// 8-byte ids). The previous one answers only while the one-time prekey
/// held is the one the current pair was made with: the one-time prekey
/// every bundle naming the previous pair was published with is then gone
/// (every writer that replaces the one-time prekey drops the previous pair
/// too, `PrekeyRecord::renew_one_time_prekey`; this check does not rely on
/// it). A handshake always names a one-time prekey, and it must be the one
/// held.
///
/// A device answers only its own version (version-2 design, section 8,
/// rule 2): the pairs of `record` are signed, and their ids made, under
/// [`WIRE_VERSION`]. The parser yields no other version, so the check on
/// the handshake's version here is never the one that refuses.
pub(crate) fn check_answerable(
    record: &PrekeyRecord,
    handshake: &InitiatorHandshakeV2,
) -> Result<Spk, CoreError> {
    if handshake.version != WIRE_VERSION {
        return Err(CoreError::UnsupportedProtocolVersion {
            version: handshake.version.protocol_version(),
            suite: handshake.version.cipher_suite(),
        });
    }
    let which = if record.current.id() == handshake.prekey_id {
        Spk::Current
    } else if record.prev.as_ref().is_some_and(|p| p.id() == handshake.prekey_id)
        && record.opk.is_some()
        && record.opk_id() == record.born_opk
    {
        Spk::Previous
    } else {
        return Err(CoreError::StaleSignedPrekey);
    };
    match record.opk_id() {
        Some(held) if held == handshake.opk_id => Ok(which),
        _ => Err(CoreError::OneTimePrekeyUnavailable {
            opk_id: handshake.opk_id,
        }),
    }
}

/// The two pinned cards of a responder's exchange, as `x3dh_v2` takes them:
/// this device's own (its identity) and the initiator's, `card`.
pub(crate) fn responder_cards(identity: &Identity, card: &Card) -> Result<(PinnedIdentity, PinnedIdentity), CoreError> {
    Ok((own_card(identity), card.pinned_identity()?))
}

/// The card of this device's own identity, as `x3dh_v2` takes it.
pub(crate) fn own_card(identity: &Identity) -> PinnedIdentity {
    PinnedIdentity {
        identity_pk: PublicKey::from(&identity.dh_key),
        signing_pk: identity.signing_key.verifying_key(),
    }
}

/// The responder's session for `handshake`: X3DH of the handshake's
/// version (as parsed: `InitiatorHandshakeV2::version`) with this device's
/// identity, the pair `pair` (the current or the previous one, as
/// `check_answerable` chose), the one-time prekey `opk_sk` the handshake
/// names, and both pinned cards (`their_card` is the initiator's, looked up
/// in the store by the caller); and the Double Ratchet initialised from the
/// root key, a version-3 ratchet on the responder's side
/// (`DoubleRatchet::init_bob_v3`: it answers rekey offers). The session's
/// protocol version is that same parsed version, the one its root key is
/// derived under: if the first message authenticates under it, the
/// initiator derived under that version too. Shared by the promotion (`accept_first_message`, which has
/// taken the one-time prekey out of the prekey record) and the check beside
/// an own session (`ArciumCore::beside_authenticates`, which only reads
/// it), so both derive exactly the same keys. The ML-KEM decapsulation runs
/// here, for every candidate first message (counted when it fails:
/// `failed_first`).
pub(crate) fn responder_session(
    identity: &Identity,
    their_card: &Card,
    pair: &PrekeyPair,
    opk_sk: &StaticSecret,
    handshake: &InitiatorHandshakeV2,
) -> Result<Session, CoreError> {
    let (our_card, their_card) = responder_cards(identity, their_card)?;
    #[cfg(test)]
    decapsulations::note();
    let pq_prekey_sk = pair.pq_secret();
    let prekeys = ResponderPrekeysV2 {
        signed_prekey_sk: pair.signed_prekey_sk(),
        pq_prekey_sk: &pq_prekey_sk,
        one_time_prekey_id: handshake.opk_id,
        one_time_prekey_sk: opk_sk,
    };
    let bob_session = x3dh_respond_for(
        handshake.version,
        &identity.dh_key,
        &our_card,
        &prekeys,
        &their_card,
        handshake.ephemeral_pk,
        &handshake.kem_ciphertext,
    )?;
    let ratchet = DoubleRatchet::init_bob_v3(&bob_session.root_key, pair.signed_prekey_sk().clone());
    // This runs for every candidate first message, including ones that will
    // not authenticate. The ratchet holds its own copy and wipes it on drop;
    // this one is wiped now rather than after a store commit.
    drop(bob_session.root_key);
    // Owner is the initiator identity this handshake was answered for, not
    // anything the caller asserted separately.
    Ok(Session {
        ratchet,
        ad: bob_session.ad.clone(),
        peer_identity_pk: handshake.identity_pk.to_bytes(),
        protocol_version: handshake.version.protocol_version(),
    })
}

/// Whether `wire` can be the first message of a session this device
/// answers as responder: the first message of the initiator's first sending
/// chain, whose ratchet header reads `pn` = 0 and `n` = 0. A session starts
/// there (`DoubleRatchet::init_alice`), and whatever the initiator commits
/// first on it is that message: on a session started by
/// `NetworkMessenger::start_session`, the OPEN, committed with the session
/// in one transaction (on one made with `establish_session_initiator`
/// alone, its first send). It stays in the initiator's outbox,
/// retransmitted, until the session is confirmed or given up. Only such a
/// message is tried as a first message (one ML-KEM decapsulation each): a
/// later message of the same session waits until the first one has made
/// the session, and of another session of the contact (an older one, which
/// the relay may still hold) only that session's first message is tried,
/// and counted when it fails, as a message forged with this header is
/// (`failed_first`).
pub(crate) fn can_be_first(wire: &[u8]) -> bool {
    Header::from_bytes(wire).is_ok_and(|h| h.pn == 0 && h.n == 0)
}

/// Creates the responder session for `provisional` from the initiator's
/// first message `wire`, if it authenticates (see `establish_session_responder`).
/// A message that cannot be the first one ([`can_be_first`]) is not tried:
/// `NoSession`, as for a message with no session at all, so the network
/// layer keeps it until the first message has made the session; one too
/// short to hold a ratchet header is malformed, as before.
///
/// X3DH runs again from the provisional handshake against the prekeys held
/// now, which are checked again first, and against the initiator's pinned
/// card read now. The session is stored — together with the prekey record
/// with a new one-time prekey in place of the one it used and without a
/// previous pair, only if that record is still byte-identical to the one
/// read here — only if `wire` decrypts under it; otherwise nothing is
/// written but the count of first messages that failed under the pair
/// (`failed_first`). Under the previous pair, its secrets are taken out of
/// the record and wiped when this returns. The pair is not rotated here:
/// the next round does, because the one-time prekey changed ((E),
/// `plan_rotation`). Once that count has reached its bound for the
/// initiator and the pair, nothing is decapsulated: `StaleSignedPrekey`.
///
/// The session's version is the one its root key was derived under
/// (`responder_session`), read from the session, not from the stored
/// handshake's header. A handshake of a version below the contact's version
/// floor makes no session (`version_floor::check_answer`,
/// `BelowVersionFloor`): the floor is read here, under the same lock as the
/// commit, also when it rose since the handshake was recorded. The contact's
/// floor is raised to the session's version, if that is above the effective
/// floor, in the same transaction (docs/PQ-VERSION-FLOOR-DESIGN.md, section
/// 3.1): the first message authenticates under a root key bound to that
/// version, and the raise commits only with it. If another instance changed
/// the floor record since it was read here, nothing is written: a `Storage`
/// error, and the message is tried again at the next round.
pub(crate) fn accept_first_message(
    identity: &Identity,
    versions: Versions,
    store: &mut EncryptedStore,
    messenger: &mut Messenger,
    session_id: u64,
    provisional: ProvisionalHandshake,
    wire: &[u8],
) -> Result<Received, CoreError> {
    match Header::from_bytes(wire) {
        Ok(header) if header.pn == 0 && header.n == 0 => {}
        Ok(_) => return Err(CoreError::NoSession { session_id }),
        Err(_) => return Err(CoreError::messaging(session_id, MessagingError::MalformedMessage)),
    }
    let handshake = unpack_initiator_handshake(&provisional.handshake)?;
    let peer = provisional.peer_identity_pk;
    if handshake.identity_pk.to_bytes() != peer {
        return Err(CoreError::InvalidSessionState {
            session_id,
            msg: "provisional handshake does not match its peer".into(),
        });
    }
    let card = pinned(store, &peer)?.ok_or(CoreError::UnknownContact)?;
    // The accept path of the floor (design section 4): nothing is derived
    // for a handshake below it.
    let floor = StoredFloor::read(store, &peer)?;
    version_floor::check_answer(versions, &floor, handshake.version.protocol_version())?;
    let record_bytes = Zeroizing::new(store.get(PREKEYS_KEY)?);
    let mut record = unpack_prekeys(&record_bytes)?;
    let live = failed_first::live_pairs(&record);
    let our_identity_pk = PublicKey::from(&identity.dh_key);
    let answerable = check_answerable(&record, &handshake).and_then(|which| {
        if failed_first::spent(store, &peer, &handshake.prekey_id)? {
            return Err(CoreError::StaleSignedPrekey);
        }
        Ok(which)
    });
    let which = match answerable {
        Ok(which) => which,
        Err(refused) => {
            // Another instance on this database may have created the session
            // from this handshake since it was read here, consuming its prekey.
            // The message then belongs to that session.
            return match messenger.peer_of(store, session_id) {
                Ok(Some(_)) => messenger
                    .receive(store, our_identity_pk.to_bytes(), session_id, wire)
                    .map_err(|e| CoreError::messaging(session_id, e)),
                Ok(None) => Err(refused),
                Err(e) => Err(CoreError::messaging(session_id, e)),
            };
        }
    };
    let (_, taken) = record.opk.take().ok_or(CoreError::OneTimePrekeyUnavailable {
        opk_id: handshake.opk_id,
    })?;
    // Out of the record before it is packed: the record written with the
    // session holds no previous pair (`renew_one_time_prekey`).
    let previous = record.prev.take();
    record.renew_one_time_prekey();
    let renewed = pack_prekeys(&record);
    let pair = match which {
        Spk::Current => &record.current,
        Spk::Previous => previous.as_ref().ok_or(CoreError::StaleSignedPrekey)?,
    };

    let session = responder_session(identity, &card, pair, &taken, &handshake)?;
    let session_version = session.protocol_version;
    let mut extra = vec![
        SideWrite::replace(PREKEYS_KEY.into(), record_bytes, renewed).map_err(|_| CoreError::Storage {
            msg: "prekey record key is reserved".into(),
        })?,
        accepted_handshake_write(store, &peer, &provisional.handshake)?,
    ];
    // The floor's raise, if any, last: its index tells its conflict apart.
    let floor_raise = floor
        .raise(versions, &peer, session_version)?
        .map(|w| {
            extra.push(w);
            extra.len() - 1
        });
    let first = FirstContact {
        handle: session_id,
        session,
        provisional,
        extra,
    };
    match messenger.accept_first_message(store, our_identity_pk.to_bytes(), first, wire) {
        Ok(received) => Ok(received),
        // The version floor changed since it was read: another instance
        // raised it. Nothing was written; tried again at the next round.
        Err(MessagingError::ExtraConflict { index, .. }) if Some(index) == floor_raise => Err(CoreError::Storage {
            msg: "the contact's version floor changed meanwhile".into(),
        }),
        // The prekey record (or the accepted-handshake record) changed since
        // it was read: another first message consumed the one-time prekey
        // first.
        Err(MessagingError::ExtraConflict { .. }) => Err(CoreError::OneTimePrekeyUnavailable {
            opk_id: handshake.opk_id,
        }),
        // Decapsulated under the pair, and not authenticated: counted
        // (N2, `failed_first`).
        Err(e @ (MessagingError::Ratchet(_) | MessagingError::MalformedMessage)) => {
            failed_first::note_failure(store, &peer, &handshake.prekey_id, &live)?;
            Err(CoreError::messaging(session_id, e))
        }
        Err(e) => Err(CoreError::messaging(session_id, e)),
    }
}

/// The side write replacing this device's one-time prekey when its own
/// initiator session is confirmed: the first message from the peer
/// committed on it (`Messenger::with_confirm_hook`). The previous pair
/// goes with it (`PrekeyRecord::renew_one_time_prekey`). The prekey
/// record held now is compared at commit, as when a first message consumes
/// a prekey.
///
/// Why: a handshake stays answerable for as long as the one-time prekey it
/// names is the published one and the pair it names is held, and a pair is
/// held for up to about two periods of rounds that publish the bundle (tracker R-6, `plan_rotation`). Replacing the one-time prekey here makes every
/// handshake built from a bundle this device published before its session
/// with the peer was established unanswerable at once:
/// - a handshake of the peer recorded beside this session, whose first
///   message may have authenticated here, read with the prekey but never
///   accepted (a simultaneous start this device's session won), so that a
///   later leak of the store does not read those messages;
/// - a handshake of the peer this device never saw (withheld, or given up
///   by the peer), so that it and its first message, replayed later, cannot
///   replace the established session (option B): only a restart the peer
///   makes from a bundle published after this point can.
///
/// The cost: another contact's handshake that names the replaced prekey is
/// refused and that contact starts again, as after a first message consumed
/// it; so is a contact's restart of an established session (the network
/// layer refuses it, `record_restart`). Nothing when no prekey record is
/// held or it cannot be read.
pub(crate) fn replace_prekey_on_confirm(
    store: &EncryptedStore,
    _beside: Option<&ProvisionalHandshake>,
) -> Result<Vec<SideWrite>, MessagingError> {
    let bytes = match store.get(PREKEYS_KEY) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(StorageError::NotFound | StorageError::Decryption) => return Ok(Vec::new()),
        Err(e) => return Err(MessagingError::Store(e)),
    };
    let Ok(mut record) = unpack_prekeys(&bytes) else {
        return Ok(Vec::new());
    };
    if record.opk.is_none() {
        return Ok(Vec::new());
    }
    record.renew_one_time_prekey();
    let write = SideWrite::replace(PREKEYS_KEY.into(), bytes, pack_prekeys(&record))
        .map_err(MessagingError::SideWrite)?;
    Ok(vec![write])
}

/// Test aid: how many times `responder_session` ran (each run is one ML-KEM
/// decapsulation), on this thread.
#[cfg(test)]
pub(crate) mod decapsulations {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn note() {
        COUNT.with(|c| c.set(c.get() + 1));
    }

    pub(crate) fn count() -> u64 {
        COUNT.with(Cell::get)
    }
}
