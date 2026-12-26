//! Receiving: what one envelope does, handshakes recorded beside a session,
//! settling accepted messages, receipts, and naming messages beyond recall.

use super::*;

impl NetworkMessenger {
    /// Decides what happens to one fetched envelope. An error return aborts
    /// the round; everything not yet deleted stays on the relay.
    pub(super) fn process(&self, env: Envelope, budget: &Budget, report: &mut SyncReport) -> Result<Fate, CoreError> {
        let sender = env.sender();
        let card = {
            let store = self.core.store.lock().map_err(|_| CoreError::Storage {
                msg: "mutex poisoned".into(),
            })?;
            pinned(&store, &sender)?
        };
        if card.is_none() {
            report.dropped += 1;
            return Ok(Fate::Delete);
        }
        let handle = handle_of(&sender);
        match env {
            Envelope::Handshake { handshake, .. } => {
                // The handshake must be the sender's own: its initiator key is
                // what the session is keyed from. (`Envelope::decode` took
                // exactly its fixed length out of the filled envelope.)
                if handshake.get(4..36) != Some(&sender[..]) {
                    report.dropped += 1;
                    return Ok(Fate::Delete);
                }
                // A session of another contact under the same handle is not
                // the sender's: the handshake then goes the way of a first
                // one, and the core refuses it (`SessionIdCollision`).
                let has_session = self.has_session_with(&sender)?;
                // A responder session an older build stored on receipt of a
                // handshake, untouched since, does not stop the handshake
                // here: `establish_session_responder` alone decides whether
                // it retires that session (docs/S2-B2-DURABLE-MESSAGING.md,
                // section 4b). Nothing is decided or changed here.
                let legacy = has_session && self.core.is_legacy_unconfirmed(handle)?;
                if has_session && !legacy {
                    // No session is replaced by a handshake. If ours is an
                    // unconfirmed start of our own, the handshake is recorded
                    // beside it and raises nothing: its bytes are public, so
                    // a mailbox writer can make one (tracker R-13). Both
                    // sides having started is recorded only once the
                    // contact's first message under it authenticates (the
                    // `Message` branch). (A handshake only recorded here is
                    // not a session and does not reach this branch: it may
                    // be replaced.)
                    if self.own_unconfirmed(handle)? {
                        return self.record_beside(sender, &handshake, handle, report);
                    }
                    // Beside an established session it may be the
                    // contact's restart (option B): recorded the same way,
                    // and only its first message, authenticating there,
                    // replaces the session (`take_message`).
                    if self.confirmed(handle)? {
                        return self.record_restart(sender, &handshake, handle, report);
                    }
                    report.dropped += 1;
                    return Ok(Fate::Delete);
                }
                // Recorded as provisional only: the session is created when
                // the initiator's first message authenticates under it.
                match self.core.establish_session_responder(handle, handshake.clone()) {
                    Ok(()) => Ok(Fate::Delete),
                    Err(e) if transient(&e) => {
                        report.errors.push(e.to_string());
                        Ok(Fate::Keep)
                    }
                    // Refused, so the older session stays (something is
                    // pending on it, it changed meanwhile into a session that
                    // is never replaced, or this handshake cannot be
                    // answered — such as a retransmission of the handshake
                    // that session came from): dropped, as for any other
                    // session.
                    Err(_) if legacy => {
                        report.dropped += 1;
                        Ok(Fate::Delete)
                    }
                    Err(e) => {
                        // Nothing is stored for the user (tracker R-61):
                        // nothing authenticated this handshake, its bytes
                        // are public, so whoever can write to the mailbox
                        // in the contact's name can make one that is
                        // refused. The round reports it, below.
                        //
                        // No session holds this handshake and its prekeys are
                        // gone: tell the initiator, so it can start again.
                        self.refuse_handshake(sender, &handshake, &e)?;
                        report.dropped += 1;
                        report.errors.push(format!("handshake refused: {e}"));
                        Ok(Fate::Delete)
                    }
                }
            }
            // A handshake of a version or suite this build does not
            // support, from a pinned contact: the contact runs an earlier
            // build (version 1 or 2) or a later one. It is refused with reason 4,
            // never answered with a session of that version (design section
            // 8, rule 2), so that build learns why (instead of
            // retransmitting into silence), within the same per-contact
            // limit as every refusal, and the user is told who has to
            // update (`chat::version_note`, by the unauthenticated version
            // byte), only when a refusal is queued: a flood within the limit
            // writes nothing. A stranger's (above) gets no answer.
            Envelope::UnsupportedHandshake { body, .. } => {
                if self.queue_refusal(sender, &body, RefusalReason::UnsupportedVersion)? {
                    chat::set_note(self, &sender, chat::version_note(self.core.versions().own, body[0], true))?;
                }
                report.dropped += 1;
                Ok(Fate::Delete)
            }
            Envelope::Refusal { refusal, .. } => {
                let card = card.expect("checked above");
                self.take_refusal(&sender, &card, &refusal, budget, report)?;
                Ok(Fate::Delete)
            }
            Envelope::Message { wire, .. } => self.take_message(sender, handle, &wire, report),
        }
    }

    /// A message envelope from the pinned contact `sender` (`process`).
    fn take_message(
        &self,
        sender: [u8; 32],
        handle: u64,
        wire: &[u8],
        report: &mut SyncReport,
    ) -> Result<Fate, CoreError> {
        // Without a session, the message is either the first one of a
        // recorded handshake — which creates the session if it
        // authenticates — or waits for its handshake (`NoSession`).
        let first = !self.has_session_with(&sender)?;
        // Another contact's session holds the sender's handle: the core,
        // which takes the handle alone, would read the message under that
        // session. There is none with the sender, and none can be made
        // while that one stands; the message waits, as without a handshake.
        if first && self.core.session_peer(handle)?.is_some() {
            return Ok(Fate::Keep);
        }
        // The contact withdrew its session after another restart or
        // withdrawal within the interval, and this device starts the next
        // one: a first message of the contact makes none here meanwhile
        // (`must_wait_for_ours`). It waits, as without a handshake.
        if first && self.must_wait_for_ours(&sender) {
            return Ok(Fate::Keep);
        }
        let received = self.core.receive_committed(handle, wire);
        // Not a message of our established session: it may be the contact's
        // first message under a handshake recorded beside it, that is, the
        // contact restarted the session (option B). That it authenticates
        // there needs the contact's identity secret (or this device's
        // signed-prekey secret, while that is still held: NET-MESSAGING
        // section 8), and the handshake must
        // name this device's current one-time prekey, which a replay of a
        // handshake older than our session does not (`ArciumCore::new`
        // replaces it when an own session is confirmed). Checked before a far
        // skip, which would otherwise take the message. A failed check is
        // reported and must not abort the round.
        //
        // Not within `RESTART_INTERVAL` of the last restart accepted from
        // this contact (`restart_due`): nothing is checked (so decapsulated)
        // then, and the message goes the way of any that does not decrypt.
        // The handshake stays recorded, and the contact sends its first
        // message again until our receipt.
        if !first
            && matches!(received, Err(CoreError::Crypto { .. }))
            && self.restart_due(&sender)
            && self.confirmed(handle)?
        {
            match self.core.beside_authenticates(handle, &sender, wire) {
                Ok(true) => {
                    self.accept_restart(&sender, handle)?;
                    self.note_restart(sender, false);
                    crash_point("restart_after_retire");
                    // No session now: the message is read as the first one
                    // of the recorded handshake, which creates the new one.
                    return self.take_message(sender, handle, wire, report);
                }
                Ok(false) => {}
                Err(e) => report
                    .errors
                    .push(format!("checking a restart beside our session: {e}")),
            }
        }
        if !first
            && matches!(received, Err(CoreError::Crypto { .. }))
            && self.far_candidate(handle, wire, report)
        {
            // Tried once the message pass is over (`far_pass`).
            return Ok(Fate::Delete);
        }
        match received {
            Ok(Received::Accepted(message)) => {
                self.far_progress(handle, report);
                self.contact_heard(handle, &message.plaintext);
                report.accepted += 1;
                if first {
                    report.sessions_accepted += 1;
                }
                crash_point("after_accept");
                self.settle(handle, &message.message_id, &message.plaintext, report)?;
                crash_point("after_settle");
                Ok(Fate::Delete)
            }
            Ok(Received::Duplicate { message_id, .. }) => {
                report.duplicates += 1;
                self.receipt_again(handle, &sender, &message_id)?;
                Ok(Fate::Delete)
            }
            Err(CoreError::NoSession { .. }) => Ok(Fate::Keep),
            Err(CoreError::Crypto { .. }) => {
                // Not a message of our session. If ours is an
                // unconfirmed start of our own, this may be the
                // contact's first message under a handshake
                // recorded beside it. If it authenticates there —
                // which needs the contact's identity secret (or a
                // signed-prekey secret we still hold, NET-MESSAGING
                // section 8) — both
                // devices started a session with each other: the
                // conflict is recorded so the application can show
                // it (section 10). Nothing else is stored.
                //
                // The message is deleted, like any message that
                // does not decrypt here. That loses nothing: the
                // contact keeps it in its outbox and retransmits it,
                // with its handshake, until our receipt (which no
                // session here can give) or until it gives up that
                // session itself. It can only be accepted after
                // `resolve_session_conflict` removed our session, and
                // until then the contact's session stays unconfirmed,
                // so the retransmission is still running then.
                //
                // A beside record that cannot be read or decoded
                // counts as none, as `record_handshake_beside` and
                // `remove_session` treat it: the check is reported
                // and the message is deleted. It must not abort the
                // round, or anyone who stores a message "from" the
                // contact would stall every round here.
                //
                // Once the conflict is recorded the answer is known,
                // and nothing more is checked (so decapsulated)
                // beside our session while it stands: the contact's
                // retransmissions of its first message, and anyone's
                // replays of it, cost nothing (N2, `failed_first`). A
                // chat record that cannot be read or decoded counts as
                // no conflict recorded, and is reported: it must not
                // abort the round either.
                if !first && self.own_unconfirmed(handle)? && !self.conflict_recorded(&sender, report) {
                    match self.core.beside_authenticates(handle, &sender, wire) {
                        // A chat record that cannot be written leaves the
                        // conflict unrecorded, reported: the contact
                        // retransmits its first message, which is checked
                        // again.
                        Ok(true) => match chat::set_flag(self, &sender, chat::CONFLICT) {
                            Ok(()) => crash_point("conflict_after_flag"),
                            Err(e) => report.errors.push(format!("recording a session conflict: {e}")),
                        },
                        Ok(false) => {}
                        Err(e) => report
                            .errors
                            .push(format!("checking a first message beside our session: {e}")),
                    }
                }
                // A message of our session whose key is gone (it
                // arrived after the key was evicted) can never be
                // read: name it to the contact, who then stops
                // sending it (R-21). Once our session has received
                // from the contact, that includes a message of a chain
                // it no longer knows (left more than `MAX_PREV_CHAINS`
                // steps ago, or of another session of the contact), on
                // its second arrival (`forgotten_seen`); a forged
                // message looks the same. Only the contact can read the
                // GONE message, and it changes nothing for an id the
                // contact has not pending, so a forged message gains
                // nothing, and draws at most one GONE per session per
                // round. A failed check is reported and must not abort
                // the round.
                if !first {
                    let id = message_id(wire);
                    let named = match self.core.beyond_recall(handle, wire) {
                        Ok(Recall::KeyGone) => true,
                        Ok(Recall::ForgottenChain) => self.seen_again(handle, id),
                        Ok(Recall::Unknown) => false,
                        Err(e) => {
                            report
                                .errors
                                .push(format!("checking whether a message is beyond recall: {e}"));
                            false
                        }
                    };
                    if named {
                        self.gone.lock().expect("gone").entry(handle).or_default().push(id);
                    }
                }
                report.dropped += 1;
                Ok(Fate::Delete)
            }
            // The recorded handshake can no longer be answered: the
            // prekeys it names rotated or were consumed since. Reported,
            // and nothing stored for the user (tracker R-61): the check
            // authenticates nothing, and a handshake anyone can make
            // reaches it. (With two instances on one database a genuine
            // first message can authenticate and still end here, its
            // commit having lost its precondition on the prekey record:
            // `docs/NET-MESSAGING.md` section 7.)
            Err(
                e @ (CoreError::StaleSignedPrekey
                | CoreError::OneTimePrekeyUnavailable { .. }
                | CoreError::OneTimePrekeyRequired),
            ) => {
                report.dropped += 1;
                report.errors.push(format!("handshake refused: {e}"));
                Ok(Fate::Delete)
            }
            Err(CoreError::SessionUnresolved { .. }) => {
                self.core.recover_session(handle)?;
                Ok(Fate::Keep)
            }
            Err(e) => {
                report.errors.push(e.to_string());
                Ok(Fate::Keep)
            }
        }
    }

    /// Whether a restart of the established session by `peer` may be accepted
    /// now: `peer` neither replaced nor withdrew a session here within
    /// [`RESTART_INTERVAL`], in this process.
    ///
    /// Every accepted restart consumes this device's one-time prekey, the
    /// only one its bundle holds: a handshake another contact built from
    /// that bundle is then refused and made again. A contact that restarts
    /// over and over, each time from the bundle just published, could keep
    /// every other contact from starting or restarting a session. With the
    /// interval it cannot do so round after round. (A bundle with several
    /// one-time prekeys would end the contention; that is another bundle
    /// format.)
    ///
    /// Kept in memory, so a new process accepts one restart per contact at
    /// once.
    pub(super) fn restart_due(&self, peer: &[u8; 32]) -> bool {
        self.recent_restart(peer).is_none()
    }

    /// Whether `peer` withdrew a session here (`refusals::take_withdrawal`)
    /// within [`RESTART_INTERVAL`], when it had already replaced or withdrawn
    /// one within the interval before that. Its first message then makes no
    /// session here: a withdrawal followed by a new handshake replaces a
    /// session as a restart does, and would go around `restart_due`. This
    /// device starts the next session itself (`chat::accept_withdrawal`).
    fn must_wait_for_ours(&self, peer: &[u8; 32]) -> bool {
        self.recent_restart(peer) == Some(true)
    }

    /// The entry of `restarts` for `peer`, if within the interval: whether
    /// its first messages make no session ([`Self::must_wait_for_ours`]).
    fn recent_restart(&self, peer: &[u8; 32]) -> Option<bool> {
        let interval = self.limits().restart_interval;
        let restarts = self.restarts.lock().expect("restarts");
        restarts.get(peer).filter(|(t, _)| t.elapsed() < interval).map(|(_, wait)| *wait)
    }

    /// Notes that `peer` replaced or withdrew its session here now, and
    /// whether its first messages make no session within the interval
    /// (`wait`). (No restart is accepted within the interval, so none
    /// overwrites an entry that still counts.)
    pub(super) fn note_restart(&self, peer: [u8; 32], wait: bool) {
        self.restarts.lock().expect("restarts").insert(peer, (Instant::now(), wait));
    }

    /// Whether a conflict with `peer` is recorded (`take_message`). A chat
    /// record that cannot be read or decoded counts as none, and the error
    /// is listed in `report`.
    fn conflict_recorded(&self, peer: &[u8; 32], report: &mut SyncReport) -> bool {
        chat::has_flag(self, peer, chat::CONFLICT).unwrap_or_else(|e| {
            report.errors.push(format!("reading the chat record: {e}"));
            false
        })
    }

    /// Whether our session under `handle` is an unconfirmed start of our
    /// own: this device initiated it and no message from the peer has
    /// authenticated under it yet.
    fn own_unconfirmed(&self, handle: u64) -> Result<bool, CoreError> {
        Ok(self.core.initiator_handshake(handle)?.is_some() && !self.confirmed(handle)?)
    }

    /// Records `handshake` from the pinned contact `peer` beside our own
    /// unconfirmed session with it (docs/S2-B2-DURABLE-MESSAGING.md,
    /// section 4c). Nothing else changes and no flag is set: the record has
    /// no authority, and a later handshake replaces it.
    ///
    /// A handshake this device can never answer (the prekeys it names were
    /// consumed or rotated) is refused as a responder refuses one (section
    /// 6): the refusal is sent, so a genuine initiator gives that session up
    /// and starts again from the current bundle. Without it, a simultaneous
    /// start in which the contact's handshake cannot be answered here would
    /// never show a conflict on this device, and with this device's key the
    /// greater nobody could resolve it. A refusal changes nothing at a peer
    /// whose current handshake it does not name, so one elicited by a forged
    /// handshake is dropped there. No flag is set for the user, as for any
    /// refused handshake (tracker R-61).
    fn record_beside(
        &self,
        peer: [u8; 32],
        handshake: &[u8],
        handle: u64,
        report: &mut SyncReport,
    ) -> Result<Fate, CoreError> {
        match self.core.record_handshake_beside(handle, handshake) {
            Ok(()) => {
                crash_point("beside_after_record");
                Ok(Fate::Delete)
            }
            Err(e) if transient(&e) => {
                report.errors.push(e.to_string());
                Ok(Fate::Keep)
            }
            Err(e) => {
                self.refuse_handshake(peer, handshake, &e)?;
                report.dropped += 1;
                report.errors.push(format!("handshake refused: {e}"));
                Ok(Fate::Delete)
            }
        }
    }

    /// Records `handshake` from the pinned contact `peer` beside our
    /// established session with it, as a possible restart of the session by
    /// the contact (option B; `docs/S2-B2-DURABLE-MESSAGING.md` section 4c).
    /// Nothing else changes: the record has no authority, and a later
    /// handshake replaces it.
    ///
    /// A handshake this device cannot answer is refused as beside our own
    /// session (`record_beside`), so a contact whose restart names a
    /// one-time prekey that changed since (another contact's first message
    /// consumed it, or a confirmation of our own session replaced it) gives
    /// that restart up and makes it again from the current bundle. Without
    /// the refusal it would wait for good. Never refused: a late
    /// retransmission of the handshake our responder session came from,
    /// byte for byte (`ArciumCore::is_accepted_handshake`; a session is
    /// made from exactly the bytes of its handshake), whose
    /// one-time prekey we consumed when we accepted it. The contact
    /// retransmits it until our receipt arrives, and a refusal naming it
    /// would end the session the contact has just made. A copy whose bytes
    /// a relay changed is refused, and the refusal names those bytes, which
    /// the contact's handshake is not: the contact drops it. No error is
    /// reported: nothing here needs this user.
    fn record_restart(
        &self,
        peer: [u8; 32],
        handshake: &[u8],
        handle: u64,
        report: &mut SyncReport,
    ) -> Result<Fate, CoreError> {
        match self.core.record_handshake_beside(handle, handshake) {
            Ok(()) => {
                crash_point("restart_after_record");
                Ok(Fate::Delete)
            }
            Err(e) if transient(&e) => {
                report.errors.push(e.to_string());
                Ok(Fate::Keep)
            }
            Err(e) => {
                if !self.core.is_accepted_handshake(&peer, handshake)? {
                    self.refuse_handshake(peer, handshake, &e)?;
                }
                report.dropped += 1;
                Ok(Fate::Delete)
            }
        }
    }

    /// Whether the message `id` of a chain the session `handle` no longer
    /// knows was seen before (R-21, `forgotten_seen`): then it is named.
    /// Either way it becomes the session's newest note, the least recently
    /// seen one dropped once [`FORGOTTEN_SEEN_PER_SESSION`] are held.
    fn seen_again(&self, handle: u64, id: [u8; 32]) -> bool {
        let mut seen = self.forgotten_seen.lock().expect("forgotten_seen");
        let ids = seen.entry(handle).or_default();
        let again = match ids.iter().position(|seen| *seen == id) {
            Some(at) => {
                ids.remove(at);
                true
            }
            None => {
                if ids.len() >= FORGOTTEN_SEEN_PER_SESSION {
                    ids.pop_front();
                }
                false
            }
        };
        ids.push_back(id);
        again
    }

    /// Forgets the notes of messages of chains the session `handle` no
    /// longer knows (R-21, `forgotten_seen`), and the messages this round
    /// found beyond recall under it and has not named yet (`gone`): it is
    /// gone, and a new session with the contact has the same handle. With them
    /// go the messages to receipt again (`again`), those that wait for an
    /// answer (`noted`) and the waits themselves (`answered`). One of
    /// those messages may be of that new session, read before the first
    /// message that creates it here: named there, the contact would give up
    /// a text that this device can read when it is sent again.
    pub(crate) fn forget_forgotten_notes(&self, handle: u64) {
        self.forgotten_seen.lock().expect("forgotten_seen").remove(&handle);
        self.gone.lock().expect("gone").remove(&handle);
        self.again.lock().expect("again").remove(&handle);
        self.noted.lock().expect("noted").retain(|(of, _), _| *of != handle);
        self.answered.lock().expect("answered").retain(|(of, _), _| *of != handle);
    }

    /// Test aid: how many messages found beyond recall wait to be named.
    #[cfg(test)]
    pub(crate) fn gone_len(&self) -> usize {
        self.gone.lock().expect("gone").values().map(Vec::len).sum()
    }

    /// Applies every accepted message still in the inbox that the network
    /// layer, not the application, consumes.
    pub(crate) fn settle_inbox(&self, handle: u64, report: &mut SyncReport) -> Result<(), CoreError> {
        for m in self.core.pending_committed(handle)? {
            self.settle(handle, &m.message_id, &m.plaintext, report)?;
        }
        Ok(())
    }

    /// Texts from `peer` accepted and not yet marked read, in order, each in
    /// a wiping owner. What [`received_texts`](Self::received_texts) returns
    /// to the application, before the copy that leaves Rust ownership.
    pub(crate) fn pending_texts(&self, peer: &[u8; 32]) -> Result<Vec<PendingText>, CoreError> {
        let mut texts = Vec::new();
        for m in self.core.pending_committed(self.handle_for(peer)?)? {
            if let Some(Payload::Text(text)) = Payload::decode(&m.plaintext) {
                texts.push((m.message_id, text));
            }
        }
        Ok(texts)
    }

    /// Acts on one accepted message. Idempotent: it runs again for anything
    /// still in the inbox after a crash.
    pub(super) fn settle(
        &self,
        handle: u64,
        id: &[u8],
        plaintext: &[u8],
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        let id32: [u8; 32] = id.try_into().expect("32-byte id");
        match Payload::decode(plaintext) {
            // Stays in the inbox for the application. Its receipt is
            // committed at the end of the round, with those of the other
            // messages (`commit_receipts`); until then the inbox record is
            // what a crash leaves of it, and the next round finds it there.
            Some(Payload::Text(_)) => self.owe_receipt(handle, id32, Hold::Text).map(|_| ()),
            // Stays in the inbox until its receipt is committed, for the
            // same reason; it has one already after a crash between the
            // two.
            Some(Payload::Open) => {
                if self.owe_receipt(handle, id32, Hold::Open)? {
                    crash_point("open_receipted");
                    self.core.acknowledge_incoming(handle, id.to_vec())?;
                }
                Ok(())
            }
            // A rekey carrier (docs/PQ-REKEY-V3-DESIGN.md, section 4.3): the
            // ratchet applied its control block when it decrypted it; here
            // it is answered with a receipt, as OPEN is, so that it leaves
            // the contact's outbox. One without a control block changed
            // nothing and is answered the same.
            Some(Payload::Rekey) => {
                if self.owe_receipt(handle, id32, Hold::Rekey)? {
                    crash_point("rekey_receipted");
                    self.core.acknowledge_incoming(handle, id.to_vec())?;
                }
                Ok(())
            }
            Some(Payload::Receipt(ids)) => {
                for acked in ids {
                    if self.core.acknowledge_outgoing(handle, acked.to_vec())? {
                        report.delivered += 1;
                    }
                }
                crash_point("receipt_applied");
                self.core
                    .acknowledge_incoming(handle, id.to_vec())
                    .map(|_| ())
            }
            // The contact cannot read these: a text of ours still pending
            // among them is abandoned, so it is not sent again and shows
            // NotDelivered (R-21); so is a rekey carrier, which would
            // otherwise be sent until it is replaced (design section 8.3:
            // the offer stays outstanding in the state and is made again
            // after a day; an answer's secret stays until the next offer is
            // answered). Any other id is ignored. Each named id is looked up
            // by itself: a contact can send many of these, and reading the
            // whole outbox for each would cost their number times its size.
            Some(Payload::Gone(ids)) => {
                for gone in ids {
                    let named = self.core.pending_outgoing_one(handle, &gone)?;
                    if named.is_some_and(|m| {
                        matches!(
                            m.client_message_id.first(),
                            Some(&client_id::TEXT) | Some(&client_id::CARRIER)
                        )
                    }) {
                        self.core.abandon_outgoing(handle, gone.to_vec())?;
                    }
                }
                crash_point("gone_applied");
                self.core
                    .acknowledge_incoming(handle, id.to_vec())
                    .map(|_| ())
            }
            None => {
                report.dropped += 1;
                report.errors.push("unknown payload type discarded".into());
                self.core
                    .acknowledge_incoming(handle, id.to_vec())
                    .map(|_| ())
            }
        }
    }

    /// Whether the message `id`, accepted on the session `handle`, has its
    /// receipt committed. If not, it is noted for [`Self::commit_receipts`]
    /// (`owed`).
    fn owe_receipt(&self, handle: u64, id: [u8; 32], hold: Hold) -> Result<bool, CoreError> {
        let Some(peer) = self.core.session_peer(handle)? else {
            return Err(CoreError::NoSession { session_id: handle });
        };
        if self.core.prior_send(&peer, &client_id::receipt(&id, 0))?.is_some() {
            return Ok(true);
        }
        let mut owed = self.owed.lock().expect("owed");
        let of = owed.entry(handle).or_default();
        if of.known.insert(id) {
            of.ids.push((id, hold));
        }
        Ok(false)
    }

    /// Commits the receipts of the messages this round accepted or found in
    /// the inbox without one (`owed`): for each session one receipt that
    /// names them all, up to [`wire::MAX_RECEIPT_IDS`] in one, OPENs and
    /// rekey carriers first (a session's start and its rekey wait for
    /// theirs), then texts, each in the order found.
    ///
    /// Each receipt is an envelope that counts for this device under the
    /// relay's cap for one sender until up to two of its daily marks after
    /// the contact deleted it, and the contact decides how many it draws
    /// (tracker R-97). So a receipt that names fewer than
    /// [`wire::MAX_RECEIPT_IDS`] messages is committed only while the room
    /// for answers to the contact allows it ([`Self::answer_ids`]), and
    /// takes from it. What it does not allow stays in the inbox without a
    /// receipt: the next rounds find it there, and commit one receipt for
    /// all of it once the room has grown, or once
    /// [`wire::MAX_RECEIPT_IDS`] wait. Their sender, still without a
    /// receipt, sends its messages again meanwhile, which are read as
    /// duplicates and not answered.
    ///
    /// Run at the start of a round for what the inbox holds, and at its end.
    /// What gets no receipt stays noted between the two, so that it goes with
    /// what the round accepts, and no answer to a repeat takes the room it
    /// waits for (`answer_session`).
    ///
    /// A failure is reported and leaves the round going: the messages are in
    /// the inbox, and the next round finds them.
    pub(crate) fn commit_receipts(&self, report: &mut SyncReport) {
        let owed = std::mem::take(&mut *self.owed.lock().expect("owed"));
        let mut handles: Vec<u64> = owed.keys().copied().collect();
        handles.sort_unstable();
        for handle in handles {
            match self.receipt_session(handle, &owed[&handle].ids) {
                Ok(left) if left.is_empty() => {}
                Ok(left) => {
                    let known = left.iter().map(|(id, _)| *id).collect();
                    self.owed.lock().expect("owed").insert(handle, Owed { ids: left, known });
                }
                Err(e) => report.errors.push(format!("receipting messages: {e}")),
            }
        }
    }

    /// [`Self::commit_receipts`] for one session, which `owed` was found on.
    /// Returns what got no receipt.
    fn receipt_session(
        &self,
        handle: u64,
        owed: &[([u8; 32], Hold)],
    ) -> Result<Vec<([u8; 32], Hold)>, CoreError> {
        let Some(peer) = self.core.session_peer(handle)? else {
            return Ok(Vec::new());
        };
        let mut owed = owed.to_vec();
        // Stable: within texts, and within the rest, the order found.
        owed.sort_by_key(|(_, hold)| *hold == Hold::Text);
        let mut left = owed.as_slice();
        while !left.is_empty() {
            let free = left.len() >= wire::MAX_RECEIPT_IDS;
            let count = if free {
                wire::MAX_RECEIPT_IDS
            } else {
                self.answer_ids(handle, left.len(), 0)
            };
            if count == 0 {
                break;
            }
            let (named, rest) = left.split_at(count);
            // One receipted since it was noted (`mark_read`, or another
            // instance on this store) is left out: naming it again would
            // refuse the whole receipt.
            let mut ids: Vec<[u8; 32]> = Vec::with_capacity(count);
            for (id, _) in named {
                if self.core.prior_send(&peer, &client_id::receipt(id, 0))?.is_none() {
                    ids.push(*id);
                }
            }
            if !ids.is_empty() {
                self.receipts(handle, &ids)?;
                if !free {
                    self.spend_room(handle, relay_charge(wire::ids_envelope_len(ids.len())));
                }
            }
            for (id, hold) in named {
                match hold {
                    Hold::Text => continue,
                    Hold::Open => crash_point("open_receipted"),
                    Hold::Rekey => crash_point("rekey_receipted"),
                }
                self.core.acknowledge_incoming(handle, id.to_vec())?;
            }
            left = rest;
        }
        Ok(left.to_vec())
    }

    /// Commits the first receipt for `ids`, none of which has one: for one
    /// message as [`Self::receipt`] does; for several, one message found
    /// again under the receipt id of each (`ArciumCore::send_committed_also`),
    /// so that each reads as receipted wherever that is asked
    /// (`owe_receipt`, `receipt_again`, `mark_read`). Its own id is made of
    /// all of them.
    fn receipts(&self, handle: u64, ids: &[[u8; 32]]) -> Result<(), CoreError> {
        if let [id] = ids {
            return self.receipt(handle, id, 0).map(|_| ());
        }
        let payload = Payload::Receipt(ids.to_vec()).encode()?;
        let also: Vec<Vec<u8>> = ids.iter().map(|id| client_id::receipt(id, 0)).collect();
        match self.core.send_committed_also(handle, &client_id::receipts(ids, 0), &also, &payload)? {
            SendResult::Sent { .. } => Ok(()),
            // Another instance on this store committed the receipt for the
            // same messages since they were checked: the next round finds
            // that they have one.
            _ => Err(CoreError::Storage {
                msg: "a receipt for these messages was committed before".into(),
            }),
        }
    }

    /// Whether an answer of `kind` to messages that arrived again may be
    /// committed on the session `handle` now.
    ///
    /// Every such answer is a new ratchet message with a send-id record that
    /// is never deleted, and whoever writes the mailbox (on a V2 relay its
    /// operator, or the contact itself) can make a message arrive again as
    /// often as they like (tracker R-37). An answer also leaves the outbox
    /// once the relay said it stored it, so a relay that drops the answers
    /// opens a gap in this device's sending chain, one position per answer,
    /// and past `MAX_FAR_SKIP` the contact can read nothing more of that
    /// chain. So the first answer goes at once, and each next one waits, from
    /// the one before it, 1 minute, then 2, 4 and so on, up to
    /// [`ANSWER_CAP_MINUTES`]. Something new from the contact starts
    /// that again ([`Self::contact_heard`]). It never stops for good: a
    /// contact whose receipts were lost goes on asking, and is answered.
    ///
    /// Read by the clock of [`Self::this_minute`]; one set back to before
    /// the last answer ends the wait. The waits of another session than the
    /// one from `origin` do not count.
    fn answer_due(&self, handle: u64, kind: Answer, origin: [u8; 32]) -> bool {
        let now = self.this_minute();
        let answered = self.answered.lock().expect("answered");
        answered.get(&(handle, kind)).filter(|a| a.origin == origin).is_none_or(|a| {
            now.checked_sub(a.last).is_none_or(|passed| passed >= answer_wait(a.times))
        })
    }

    /// Counts an answer of `kind` committed on the session `handle` now.
    fn note_answer(&self, handle: u64, kind: Answer, origin: [u8; 32]) {
        let mut answered = self.answered.lock().expect("answered");
        let of = answered.entry((handle, kind)).or_default();
        let before = if of.origin == origin { of.times } else { 0 };
        *of = Answered {
            origin,
            last: self.this_minute(),
            times: before.saturating_add(1),
        };
    }

    /// The session `handle` accepted a message holding `plaintext`. If it is
    /// one this device answers (a text, an OPEN or a rekey carrier), the
    /// contact sent something new: the waits of [`Self::answer_due`] start
    /// again at one minute (not at none, so a new message does not bring an
    /// answer at once). A receipt or a GONE does not count: it can itself be
    /// an answer to a repeat, and two devices whose old messages a relay
    /// repeats would keep each other's waits short for ever.
    pub(crate) fn contact_heard(&self, handle: u64, plaintext: &[u8]) {
        if !matches!(
            Payload::decode(plaintext),
            Some(Payload::Text(_) | Payload::Open | Payload::Rekey)
        ) {
            return;
        }
        let mut answered = self.answered.lock().expect("answered");
        for kind in [Answer::Receipt, Answer::Gone] {
            if let Some(of) = answered.get_mut(&(handle, kind)) {
                of.times = 1;
            }
        }
    }

    /// Answers messages that arrived again: for [`Answer::Gone`] those found
    /// beyond recall (R-21; `gone`), for [`Answer::Receipt`] those accepted
    /// before (`again`).
    ///
    /// What this round found is noted after what earlier rounds left, in id
    /// order, each message once; past [`NOTED_PER_SESSION`] it is dropped
    /// and found again when the contact sends it again. Then each session
    /// whose waits allow it ([`Self::answer_due`]) commits one message,
    /// naming the first [`wire::MAX_RECEIPT_IDS`] noted, which are then
    /// noted no more. The rest stays for the next answers, so a message does
    /// not have to arrive in the very round that may answer. Forged messages
    /// that only look late draw no more GONE messages than this either.
    ///
    /// An answer leaves the outbox once the relay accepted it, so the contact
    /// sending a named message again may never have got it: it is noted
    /// again. A failure is reported and leaves the round going, the messages
    /// noted (but see [`Self::note_unplaced`]) and the waits as they were; so
    /// does an answer that was already
    /// committed under the same id (the same messages in the same minute,
    /// after the clock was set back or in a new process), without a report:
    /// the next minute gives a new id. Notes of a session that is gone or
    /// replaced are dropped: a GONE on the new one could give up a message
    /// that can be read there.
    pub(crate) fn commit_answers(&self, kind: Answer, report: &mut SyncReport) {
        let found = match kind {
            Answer::Gone => std::mem::take(&mut *self.gone.lock().expect("gone")),
            Answer::Receipt => std::mem::take(&mut *self.again.lock().expect("again")),
        };
        let mut handles: Vec<u64> = found.keys().copied().collect();
        handles.extend(self.noted.lock().expect("noted").keys().filter(|(_, of)| *of == kind).map(|(h, _)| *h));
        handles.sort_unstable();
        handles.dedup();
        for handle in handles {
            let found = found.get(&handle).cloned().unwrap_or_default();
            if let Err(e) = self.answer_session(handle, kind, found) {
                let what = match kind {
                    Answer::Gone => "naming messages beyond recall",
                    Answer::Receipt => "receipting messages again",
                };
                report.errors.push(format!("{what}: {e}"));
            }
        }
    }

    /// [`Self::commit_answers`] for one session, which `found` was found on.
    fn answer_session(&self, handle: u64, kind: Answer, found: Vec<[u8; 32]>) -> Result<(), CoreError> {
        let origin = match self.core.session_origin(handle) {
            Ok(Some(origin)) => origin,
            Ok(None) => {
                self.noted.lock().expect("noted").remove(&(handle, kind));
                return Ok(());
            }
            Err(e) => {
                self.note_unplaced(handle, kind, found);
                return Err(e);
            }
        };
        let mut ids: Vec<[u8; 32]> = {
            let mut noted = self.noted.lock().expect("noted");
            let of = noted.entry((handle, kind)).or_default();
            if of.origin.is_some_and(|noted_on| noted_on != origin) {
                of.ids.clear();
            }
            of.origin = Some(origin);
            of.add(found);
            if of.ids.is_empty() {
                noted.remove(&(handle, kind));
                return Ok(());
            }
            of.ids.iter().copied().take(wire::MAX_RECEIPT_IDS).collect()
        };
        if !self.answer_due(handle, kind, origin) {
            return Ok(());
        }
        // Within the room for answers to the contact (tracker R-97): what it
        // does not allow now stays noted, as while a wait runs. Not while a
        // first receipt waits for that room (`commit_receipts`): answers to
        // repeats, which are smaller, would take it as it grows, and whoever
        // repeats old messages could keep the receipt back.
        // And some room is always left for the first receipts to come.
        if self.owed.lock().expect("owed").contains_key(&handle) {
            return Ok(());
        }
        ids.truncate(self.answer_ids(handle, ids.len(), ANSWER_ROOM_FOR_RECEIPTS));
        if ids.is_empty() {
            return Ok(());
        }
        ids.sort_unstable();
        let committed = match kind {
            Answer::Gone => self.name_gone(handle, &ids)?,
            Answer::Receipt => self.receipts_again(handle, &ids)?,
        };
        if committed {
            self.spend_room(handle, relay_charge(wire::ids_envelope_len(ids.len())));
            self.note_answer(handle, kind, origin);
            if let Some(of) = self.noted.lock().expect("noted").get_mut(&(handle, kind)) {
                of.ids.retain(|id| ids.binary_search(id).is_err());
            }
        }
        Ok(())
    }

    /// Notes what a round found on the session `handle` when it cannot be read
    /// which session that is (`ArciumCore::session_origin` failed). Where
    /// there are notes of this kind (also emptied ones, from an answer in the
    /// round before), it goes under the session named there: if that is no
    /// longer the one here, all of them are dropped once it can be read
    /// again. Otherwise only messages
    /// to receipt again are kept, for whichever session is here then: they
    /// were accepted, so a receipt says nothing false on any.
    /// A message beyond recall is not: another process may have replaced the
    /// session, and on the new one a GONE could give up a message that can be
    /// read there. The contact sends it again, and it is found again.
    fn note_unplaced(&self, handle: u64, kind: Answer, found: Vec<[u8; 32]>) {
        let mut noted = self.noted.lock().expect("noted");
        match noted.get_mut(&(handle, kind)) {
            Some(of) => of.add(found),
            None if kind == Answer::Receipt => noted.entry((handle, kind)).or_default().add(found),
            None => {}
        }
    }

    /// Commits a GONE naming `ids`. Whether one is in the outbox now; not if
    /// this minute's for the same ids already left it. The first for these
    /// ids has an id without a round; it may have left the outbox on the
    /// relay's acceptance, or been given up with an earlier session.
    fn name_gone(&self, handle: u64, ids: &[[u8; 32]]) -> Result<bool, CoreError> {
        let payload = Payload::Gone(ids.to_vec()).encode()?;
        let first = self.core.send_committed(handle, &client_id::gone(ids, 0), &payload)?;
        if in_outbox(&first) {
            return Ok(true);
        }
        self.core
            .send_committed(handle, &client_id::gone(ids, self.this_minute() + 1), &payload)
            .map(|sent| in_outbox(&sent))
    }

    /// Commits a receipt for `ids`, as [`Self::name_gone`] a GONE.
    fn receipts_again(&self, handle: u64, ids: &[[u8; 32]]) -> Result<bool, CoreError> {
        let payload = Payload::Receipt(ids.to_vec()).encode()?;
        self.core
            .send_committed(handle, &client_id::receipts(ids, self.this_minute() + 1), &payload)
            .map(|sent| in_outbox(&sent))
    }

    /// Test aid: messages this round found to receipt again.
    #[cfg(test)]
    pub(crate) fn note_repeats(&self, handle: u64, ids: Vec<[u8; 32]>) {
        self.again.lock().expect("again").insert(handle, ids);
    }

    /// Test aid: messages this round found beyond recall.
    #[cfg(test)]
    pub(crate) fn note_gone(&self, handle: u64, ids: Vec<[u8; 32]>) {
        self.gone.lock().expect("gone").insert(handle, ids);
    }

    /// Test aid: how many messages wait for a receipt again: (found in this
    /// round, noted in earlier ones).
    #[cfg(test)]
    pub(crate) fn receipts_waiting(&self) -> (usize, usize) {
        let noted = self.noted.lock().expect("noted");
        let of = |(_, noted): (&(u64, Answer), &Noted)| noted.ids.len();
        (
            self.again.lock().expect("again").values().map(Vec::len).sum(),
            noted.iter().filter(|((_, kind), _)| *kind == Answer::Receipt).map(of).sum(),
        )
    }

    /// Test aid: how many messages wait for an answer of `kind` on the session
    /// `handle`.
    #[cfg(test)]
    pub(crate) fn answers_noted(&self, handle: u64, kind: Answer) -> usize {
        self.noted.lock().expect("noted").get(&(handle, kind)).map_or(0, |of| of.ids.len())
    }

    pub(super) fn receipt(&self, handle: u64, id: &[u8; 32], round: u64) -> Result<SendResult, CoreError> {
        self.core.send_committed(
            handle,
            &client_id::receipt(id, round),
            &Payload::Receipt(vec![*id]).encode()?,
        )
    }

    /// The peer sent `id` again, so it may not have our receipt. If the
    /// original receipt already left the outbox, `id` is noted for a new one,
    /// committed at the end of a round with the others of the session
    /// ([`Self::commit_answers`]).
    ///
    /// Only a message that was answered when it was accepted is answered
    /// again: a text, an OPEN or a rekey carrier, whose receipt
    /// `commit_receipts` committed, found under `client_id::receipt(id, 0)`. A receipt, or a payload this build does
    /// not know, was never answered, so its duplicate is not either: a
    /// replayed receipt changes nothing (docs/NET-MESSAGING.md, section 5).
    /// Send-id records are never deleted, so the check holds for messages
    /// accepted long ago.
    fn receipt_again(&self, handle: u64, peer: &[u8; 32], id: &[u8]) -> Result<(), CoreError> {
        let id32: [u8; 32] = id.try_into().expect("32-byte id");
        if let Some(SendResult::AlreadyAcknowledged { .. }) =
            self.core.prior_send(peer, &client_id::receipt(&id32, 0))?
        {
            self.again.lock().expect("again").entry(handle).or_default().push(id32);
        }
        Ok(())
    }
}

/// The wait, in minutes, after the `times`-th answer (`times` >= 1) in a row
/// ([`NetworkMessenger::answer_due`]).
fn answer_wait(times: u32) -> u64 {
    (1u64 << times.saturating_sub(1).min(31)).min(ANSWER_CAP_MINUTES)
}

/// Whether the message of this send is in the outbox, committed now or
/// before.
fn in_outbox(sent: &SendResult) -> bool {
    matches!(sent, SendResult::Sent { .. } | SendResult::AlreadyPending { .. })
}
