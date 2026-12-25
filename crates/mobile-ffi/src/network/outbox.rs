//! Sending: when a pending message is due again, recipients held after a
//! relay refusal, and publishing what the outbox holds.

use super::*;

impl NetworkMessenger {
    /// Whether the session under `handle` has accepted a message from the
    /// peer, which then holds it too.
    pub(super) fn confirmed(&self, handle: u64) -> Result<bool, CoreError> {
        let our = self.core.our_identity_pk()?;
        let (mut store, messenger) = self.core.lock()?;
        messenger
            .has_received(&mut store, our, handle)
            .map_err(|e| CoreError::messaging(handle, e))
    }

    /// Whether the relay accepted the pending message `id` in this process's
    /// lifetime (entries of messages no longer pending are dropped:
    /// [`Self::prune_sent`]).
    pub(super) fn was_sent(&self, id: &[u8]) -> bool {
        let Ok(id) = <[u8; 32]>::try_from(id) else {
            return false;
        };
        self.last_sent.lock().expect("last_sent").contains_key(&id)
    }

    /// Whether `key` may be sent now: never sent in this process, or the
    /// wait after its last send passed. The wait is `retransmit_after` after
    /// the first send and doubles with each further one, up to the cap.
    pub(super) fn due(&self, key: &[u8; 32]) -> bool {
        let cap = self.limits().retransmit_cap;
        let sent = self.last_sent.lock().expect("last_sent");
        sent.get(key)
            .is_none_or(|(t, sends)| t.elapsed() >= self.retransmit_wait(*sends, cap))
    }

    /// The wait after the `sends`-th send (`sends` >= 1).
    pub(crate) fn retransmit_wait(&self, sends: u32, cap: Duration) -> Duration {
        let doublings = sends.saturating_sub(1).min(31);
        self.retransmit_after
            .checked_mul(1u32 << doublings)
            .unwrap_or(cap)
            .min(cap)
    }

    /// Drops the `last_sent` entries nothing reads any more (tracker R-22).
    /// Its two readers, [`Self::due`] and [`Self::was_sent`], only ask about
    /// messages still in an outbox, about a session's own handshake, and
    /// about a withdrawal still owed (D1): an
    /// acknowledged or abandoned message, a receipt (acknowledged as it is
    /// sent) and anything else of a contact without a session are never
    /// asked about again. So an entry stays while its key is the id of a
    /// pending outgoing message, the hash of the initiator handshake of a
    /// session read here, or the handshake identity of a withdrawal owed,
    /// and also when it was written after this pass began, by a
    /// send (possibly on a session created meanwhile) it may not have seen.
    pub(super) fn prune_sent(&self) -> Result<(), CoreError> {
        let since = Instant::now();
        // One listing of the outbox's key names, for every contact: no
        // outbox record is read or decrypted (tracker R-22).
        let mut live: HashSet<[u8; 32]> = self.core.pending_outgoing_ids()?.into_iter().collect();
        for (_, handle) in self.sessions()? {
            if let Some(hs) = self.core.initiator_handshake(handle)? {
                live.insert(<[u8; 32]>::from(Sha256::digest(&hs)));
            }
        }
        // A withdrawal owed (D1, `send_withdrawals`), keyed by the handshake
        // identity it names.
        for peer in self.withdrawal_peers()? {
            if let Some(identity) = self.withdrawal(&peer)? {
                live.insert(identity);
            }
        }
        self.last_sent
            .lock()
            .expect("last_sent")
            .retain(|key, (sent_at, _)| live.contains(key) || *sent_at >= since);
        Ok(())
    }

    pub(super) fn mark_sent(&self, key: [u8; 32]) {
        let mut sent = self.last_sent.lock().expect("last_sent");
        let sends = sent.get(&key).map_or(0, |(_, n)| *n);
        sent.insert(key, (Instant::now(), sends.saturating_add(1)));
    }

    /// Whether sends to `peer` wait after a relay refusal.
    pub(super) fn held(&self, peer: &[u8; 32]) -> bool {
        let cap = self.limits().retransmit_cap;
        let refused = self.refused.lock().expect("refused");
        refused
            .get(peer)
            .is_some_and(|(t, times)| t.elapsed() < self.retransmit_wait(*times, cap))
    }

    /// Test aid: how many times in a row the relay refused `peer`.
    #[cfg(test)]
    pub(crate) fn refusals_in_a_row(&self, peer: &[u8; 32]) -> u32 {
        self.refused.lock().expect("refused").get(peer).map_or(0, |(_, n)| *n)
    }

    /// Asks the relay to store `envelope` for `peer`. `Ok(false)`: the relay
    /// refused (a full mailbox, or the cap on all it stores; on V2 also what
    /// this device may have stored in all mailboxes together, and an envelope
    /// that does not name the connection's authenticated owner as its sender,
    /// which this layer never sends). It read the request and answered, so the
    /// connection is still in step and the round goes on; the recipient
    /// starts or prolongs its wait. Any other failure ends the round, as the
    /// connection's state is then unknown.
    pub(super) fn send_to(
        &self,
        conn: &mut Connection,
        peer: [u8; 32],
        envelope: Vec<u8>,
        relay_refusals: &mut RelayRefusals,
    ) -> Result<bool, CoreError> {
        match conn.send(peer, envelope) {
            Ok(_) => {
                self.refused.lock().expect("refused").remove(&peer);
                Ok(true)
            }
            Err(ClientError::Refused(code)) => {
                let mut refused = self.refused.lock().expect("refused");
                let times = refused.get(&peer).map_or(0, |(_, n)| *n);
                refused.insert(peer, (Instant::now(), times.saturating_add(1)));
                relay_refusals.note(peer, code);
                Ok(false)
            }
            Err(e) => Err(network(e)),
        }
    }

    /// Whether this publishing sends `key`: what was never sent in this
    /// process always, what is due again only in [`Publish::Due`].
    fn sends(&self, what: Publish, key: &[u8; 32]) -> bool {
        match what {
            Publish::New => !self.was_sent(key),
            Publish::Due => self.due(key),
        }
    }

    /// Sends to every session's peer what `what` selects of what is due
    /// (a session's own handshake and its pending messages alike). A peer
    /// the relay refuses gets nothing more in this round and nothing until
    /// its wait is over ([`Self::held`]), so its envelopes stay in their
    /// order; the other
    /// peers are not affected. A message whose envelope is longer than
    /// `relay::protocol::MAX_ENVELOPE` is abandoned unsent, and the messages
    /// after it go on.
    ///
    /// The contacts take turns (`NetworkMessenger::turn`). A publishing that
    /// ends early, out of time or by an error, has the next one start at the
    /// contact it ended at; but if it had started with that contact, at the
    /// one after it. One that reaches its end has the next start at the
    /// first contact. So a contact with more due than a round's budget sends
    /// cannot keep the others waiting round after round, and none is passed
    /// over because it was reached with little time left.
    pub(super) fn publish_pending(
        &self,
        conn: &mut Connection,
        sessions: &[([u8; 32], u64)],
        what: Publish,
        budget: &Budget,
        relay_refusals: &mut RelayRefusals,
        report: &mut SyncReport,
    ) -> Result<(), CoreError> {
        let our = self.core.our_identity_pk()?;
        let turn = *self.turn.lock().expect("turn");
        // From the first one too if that contact has no session any more.
        let first = turn
            .and_then(|turn| sessions.iter().position(|(peer, _)| *peer == turn))
            .unwrap_or(0);
        for nth in 0..sessions.len() {
            let (peer, handle) = &sessions[(first + nth) % sessions.len()];
            // Whatever ends this publishing at this contact, the next one
            // starts with it.
            *self.turn.lock().expect("turn") = Some(*peer);
            // Out of time: the rest is sent next round.
            if !budget.left() {
                return Ok(());
            }
            // Unless this one did: then it starts with the one after.
            if nth == 0 {
                let (after, _) = sessions[(first + 1) % sessions.len()];
                *self.turn.lock().expect("turn") = Some(after);
            }
            if relay_refusals.recipients.contains(peer) || self.held(peer) {
                continue;
            }
            let confirmed = self.confirmed(*handle)?;
            if !confirmed {
                if let Some(hs) = self.core.initiator_handshake(*handle)? {
                    let key: [u8; 32] = Sha256::digest(&hs).into();
                    if self.sends(what, &key) {
                        let env = Envelope::Handshake {
                            sender: our,
                            handshake: hs,
                        };
                        if !self.send_to(conn, *peer, env.encode(), relay_refusals)? {
                            continue;
                        }
                        self.mark_sent(key);
                        report.published += 1;
                    }
                }
            }
            // The hold (docs/PQ-VERSION-FLOOR-DESIGN.md, section 5): a
            // session this device started below its own version sends its
            // handshake (above) and its OPEN (named by that handshake), and
            // nothing else, until the contact has confirmed it. The rest
            // stays committed and goes once it is confirmed, in its order;
            // if the contact refuses the session, it never left through
            // here. Never in a build that knows one version. The session's
            // version is the one its record names (`ArciumCore::hold`,
            // which the exported `send_message` and `pending_outgoing` ask
            // too, so no message of a held session leaves the core another
            // way).
            let hold = self.core.hold(*handle)?;
            for m in self.core.pending_outgoing_all(*handle)? {
                // A text whose history entry reads `Cancelled` (the user
                // cancelled it: `chat::cancel_text`; R-15) or `NotDelivered`
                // (given up with its session, where a crash came between
                // the mark and the abandoning: R-55) is never sent again:
                // abandoned here instead.
                if let Some((&client_id::TEXT, app_id)) = m.client_message_id.split_first() {
                    if self.given_up_text(peer, app_id)? {
                        self.core.abandon_outgoing(*handle, m.message_id)?;
                        continue;
                    }
                }
                if hold.as_ref().is_some_and(|open| *open != m.client_message_id) {
                    continue;
                }
                let id: [u8; 32] = m.message_id.as_slice().try_into().expect("32-byte id");
                if !self.sends(what, &id) {
                    continue;
                }
                if !budget.left() {
                    return Ok(());
                }
                let env = Envelope::Message {
                    sender: our,
                    wire: m.wire,
                }
                .encode();
                // Longer than a relay of this build stores (tracker R-26):
                // committed by an older build through `send_text` or the raw
                // `send_message` (never a history text: `chat_send` refuses
                // one over 16 KiB), it would be refused (TOO_LARGE; past the
                // frame limit, an error that ends the round) on every try and
                // hold up every message behind it. Given up instead, never
                // sent: its send record reads abandoned (`Abandoned` to
                // `send_text` and `send_message` with its id). A relay with a
                // smaller limit can still refuse a shorter one with
                // TOO_LARGE, which then holds the contact like FULL.
                if env.len() > relay::protocol::MAX_ENVELOPE {
                    self.core.abandon_outgoing(*handle, m.message_id)?;
                    report.errors.push(TOO_LARGE_GIVEN_UP.into());
                    continue;
                }
                if !self.send_to(conn, *peer, env, relay_refusals)? {
                    break;
                }
                self.mark_sent(id);
                report.published += 1;
                // Receipts and GONE messages are not answered: each leaves
                // the outbox once the relay accepted it.
                if matches!(
                    m.client_message_id.first(),
                    Some(&client_id::RECEIPT) | Some(&client_id::GONE)
                ) {
                    crash_point("receipt_published");
                    self.core.acknowledge_outgoing(*handle, m.message_id)?;
                }
            }
        }
        *self.turn.lock().expect("turn") = None;
        Ok(())
    }

    /// Test aid: the keys `last_sent` holds.
    #[cfg(test)]
    pub(crate) fn sent_keys(&self) -> Vec<[u8; 32]> {
        self.last_sent.lock().expect("last_sent").keys().copied().collect()
    }
}
