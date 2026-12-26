//! Handshake refusals this process owes or sent (docs/NET-MESSAGING.md,
//! section 6).

use super::*;

/// Refusals this process owes or sent (docs/NET-MESSAGING.md, section 6).
pub(super) struct Refusals {
    /// Refusals not yet stored by the relay: recipient, envelope
    /// body, refused handshake's hash.
    pub(super) queued: Vec<([u8; 32], Vec<u8>, [u8; 32])>,
    /// When a refusal was last sent to each contact. It alone limits a
    /// retransmitted handshake too: refused again once the interval has
    /// passed, so a refusal the relay lost after storing it is replaced.
    pub(super) last_to: HashMap<[u8; 32], Instant>,
    /// Least time between two refusals to one contact.
    interval: Duration,
}

impl Default for Refusals {
    fn default() -> Self {
        Self {
            queued: Vec::new(),
            last_to: HashMap::new(),
            interval: REFUSAL_INTERVAL,
        }
    }
}

impl NetworkMessenger {
    /// Test aid: the least time between two refusals to one contact
    /// ([`REFUSAL_INTERVAL`] otherwise).
    #[cfg(test)]
    pub(crate) fn set_refusal_interval(&self, interval: Duration) {
        self.refusals.lock().expect("refusals").interval = interval;
    }

    /// Makes a refusal of `handshake` (for reason 4, the whole envelope
    /// body as received) for `peer` and queues it, unless one
    /// is queued for this handshake or peer already, or one was sent to this
    /// peer less than [`REFUSAL_INTERVAL`] ago. A retransmitted handshake
    /// refused before is refused again once the interval has passed.
    /// Whether a refusal was queued.
    pub(super) fn queue_refusal(
        &self,
        peer: [u8; 32],
        handshake: &[u8],
        reason: RefusalReason,
    ) -> Result<bool, CoreError> {
        let hash = handshake_hash(handshake);
        {
            let r = self.refusals.lock().expect("refusals");
            let recent = r
                .last_to
                .get(&peer)
                .is_some_and(|t| t.elapsed() < r.interval);
            if recent || r.queued.iter().any(|(to, _, h)| *to == peer || *h == hash) {
                return Ok(false);
            }
        }
        let Some(body) = self.core.make_handshake_refusal(peer, handshake, reason)? else {
            return Ok(false);
        };
        self.refusals
            .lock()
            .expect("refusals")
            .queued
            .push((peer, body, hash));
        Ok(true)
    }

    /// Queues the refusal that `e`, an error of recording `handshake` from
    /// the pinned contact `peer`, calls for (`RefusalReason::of`), if any.
    /// A refusal of reason 4 names the hash of the handshake's envelope
    /// body, fill included, as for a handshake this build cannot parse
    /// (`Envelope::UnsupportedHandshake`): that is what the initiator
    /// compares for that reason (`take_refusal`). Reason 4 is given here
    /// only for a contact whose stored version floor is above this build's
    /// own version (docs/PQ-VERSION-FLOOR-DESIGN.md, section 3.3), and then
    /// the user is told to update this app, only when a refusal is queued.
    pub(super) fn refuse_handshake(
        &self,
        peer: [u8; 32],
        handshake: &[u8],
        e: &CoreError,
    ) -> Result<(), CoreError> {
        let Some(reason) = RefusalReason::of(e) else {
            return Ok(());
        };
        if reason != RefusalReason::UnsupportedVersion {
            self.queue_refusal(peer, handshake, reason)?;
            return Ok(());
        }
        if self.queue_refusal(peer, &wire::padded_handshake_body(handshake), reason)? {
            chat::set_note(self, &peer, chat::NOTE_PEER_NEWER_RESPONDER)?;
        }
        Ok(())
    }

    /// Sends the queued refusals. A refusal stays queued, for the next round,
    /// when the relay refuses to store it (the initiator's mailbox is full),
    /// while the initiator waits after such a refusal (`held`), and when the
    /// connection fails, and once the round's budget is spent; it leaves the
    /// queue only once the relay stored it. A relay refusal does not end the
    /// round (as in `publish_pending`); a failed connection does, as every
    /// network error does, with nothing lost.
    pub(super) fn send_refusals(
        &self,
        conn: &mut Connection,
        budget: &Budget,
        relay_refusals: &mut RelayRefusals,
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        if self.refusals.lock().expect("refusals").queued.is_empty() {
            return Ok(());
        }
        // Read before the queue is taken: a failure here leaves it in place.
        let our = self.core.our_identity_pk()?;
        let queued = std::mem::take(&mut self.refusals.lock().expect("refusals").queued);
        let mut queued = queued.into_iter();
        let mut keep = Vec::new();
        let mut failed = None;
        for (peer, refusal, hash) in queued.by_ref() {
            if !budget.left() {
                // Out of time: the rest goes out next round.
                keep.push((peer, refusal, hash));
                break;
            }
            if relay_refusals.recipients.contains(&peer) || self.held(&peer) {
                keep.push((peer, refusal, hash));
                continue;
            }
            let env = Envelope::Refusal {
                sender: our,
                refusal: refusal.clone(),
            };
            match self.send_to(conn, peer, env.encode(), relay_refusals) {
                Ok(true) => {
                    let mut r = self.refusals.lock().expect("refusals");
                    r.last_to.insert(peer, Instant::now());
                    report.published += 1;
                }
                Ok(false) => keep.push((peer, refusal, hash)),
                Err(e) => {
                    keep.push((peer, refusal, hash));
                    failed = Some(e);
                    break;
                }
            }
        }
        keep.extend(queued);
        // Ahead of anything queued meanwhile, in their order.
        let mut r = self.refusals.lock().expect("refusals");
        keep.append(&mut r.queued);
        r.queued = keep;
        drop(r);
        failed.map_or(Ok(()), Err)
    }

    /// Sends the withdrawals of D1 this device owes (`chat::withdrawal_key`):
    /// to each contact whose session it waits for and holds no session with
    /// (`withdrawal_to_send`), the notice that it gave up its own session
    /// whose handshake the record names. Called before the round reads the
    /// mailbox, so a notice goes out even when the round then accepts a
    /// session the contact had already given up (a late copy of its
    /// handshake), after which it holds a session and sends none. On the
    /// schedule of a retransmission (`due`, keyed by that handshake
    /// identity), so a notice the relay lost, or one that reached the
    /// contact before it held a session from that handshake, is sent
    /// again; not limited by the refusal interval or queue. A contact the relay refused waits as
    /// for any envelope; a failed connection ends the round, with nothing
    /// lost (the record stays).
    pub(super) fn send_withdrawals(
        &self,
        conn: &mut Connection,
        budget: &Budget,
        relay_refusals: &mut RelayRefusals,
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        let owed = self.withdrawal_peers()?;
        if owed.is_empty() {
            return Ok(());
        }
        let our = self.core.our_identity_pk()?;
        for peer in owed {
            if !budget.left() {
                return Ok(());
            }
            if relay_refusals.recipients.contains(&peer) || self.held(&peer) {
                continue;
            }
            // Not while this device holds a session with the contact: the
            // one the record names, not yet removed after a crash (the
            // contact may still confirm it); one made from the contact's
            // handshake, accepted in an earlier round (a message of the
            // contact on it ends the record); or one of its own, started
            // only after a reset, which ends the wait.
            if self.has_session_with(&peer)? {
                continue;
            }
            let Some(identity) = self.withdrawal_to_send(&peer)? else {
                continue;
            };
            if !self.due(&identity) {
                continue;
            }
            let Some(notice) = self.core.make_withdrawal_notice(peer, identity)? else {
                continue;
            };
            let env = Envelope::Refusal {
                sender: our,
                refusal: notice,
            };
            if self.send_to(conn, peer, env.encode(), relay_refusals)? {
                self.mark_sent(identity);
                report.published += 1;
                crash_point("withdrawal_after_send");
            }
        }
        Ok(())
    }

    /// Acts on a withdrawal notice of D1 from the pinned contact `peer`,
    /// whose tag checked: the contact gave up its own session whose
    /// handshake `named` identifies. It counts only while our session with
    /// the contact is a responder session (we hold no handshake of our own)
    /// made from exactly that handshake (`hsacc:`); then nothing we send on
    /// it can be read there, and it is given up as a reset would
    /// (`chat::accept_withdrawal`). Anything else is dropped and changes
    /// nothing: a notice that arrives before we hold that session (the
    /// contact sends it again), a replayed or late one after the session is
    /// gone or replaced (the record names another handshake, or we hold a
    /// session of our own), or one naming another handshake.
    fn take_withdrawal(
        &self,
        peer: &[u8; 32],
        named: &[u8; 32],
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        let handle = handle_of(peer);
        #[cfg(test)]
        if self.ignores_withdrawals() {
            report.dropped += 1;
            return Ok(());
        }
        let valid = self.has_session_with(peer)?
            && self.core.initiator_handshake(handle)?.is_none()
            && self.core.accepted_handshake_is(peer, named)?;
        if !valid {
            report.dropped += 1;
            return Ok(());
        }
        // A first message of the contact may follow at once: the two together
        // are its one restart of the interval. If it had that one already,
        // none makes a session until the interval is over.
        let had_one = !self.restart_due(peer);
        self.accept_withdrawal(peer, handle)?;
        self.note_restart(*peer, had_one);
        Ok(())
    }

    /// Acts on a refusal from the pinned contact `peer`. It counts only if
    /// its tag checks for the contact's pinned identity key and ours, it
    /// names those two keys, and it names the handshake of our own session with the
    /// contact, which nothing confirmed yet (for reason 4, by the hash of the
    /// handshake's whole envelope body). Then that session can never
    /// be accepted: it is given up and a new one started (in a later round,
    /// once this one's `budget` is spent, or while the room for answers to the
    /// contact does not allow a start). Anything else is
    /// dropped and changes nothing. A withdrawal notice (reason 5, the same
    /// format) goes to [`Self::take_withdrawal`] instead, and only there:
    /// it never restarts a session as a refusal does, and a refusal never
    /// gives up a session as a withdrawal does.
    pub(super) fn take_refusal(
        &self,
        peer: &[u8; 32],
        card: &Card,
        refusal: &[u8],
        budget: &Budget,
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        let handle = handle_of(peer);
        let opened = if card.dh_pk == *peer {
            self.core.open_handshake_refusal(refusal, peer)?
        } else {
            None
        };
        if let Some(r) = &opened {
            if r.reason == RefusalReason::Withdrawn {
                return self.take_withdrawal(peer, &r.handshake_hash, report);
            }
        }
        let valid = match opened {
            Some(r) => {
                self.has_session_with(peer)?
                    && !self.confirmed(handle)?
                    && self
                        .core
                        .initiator_handshake(handle)?
                        .is_some_and(|hs| {
                            let named = match r.reason {
                                RefusalReason::UnsupportedVersion => {
                                    handshake_hash(&wire::padded_handshake_body(&hs))
                                }
                                _ => handshake_hash(&hs),
                            };
                            named == r.handshake_hash
                        })
            }
            _ => false,
        };
        if !valid {
            report.dropped += 1;
            return Ok(());
        }
        chat::restart_after_refusal(self, peer, budget, report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The interval by its number, and the default state of the refusals,
    /// which every messenger starts with, takes it.
    #[test]
    fn refusals_to_one_contact_are_at_least_ten_minutes_apart() {
        assert_eq!(REFUSAL_INTERVAL, Duration::from_secs(600));
        assert_eq!(Refusals::default().interval, REFUSAL_INTERVAL);
    }
}
