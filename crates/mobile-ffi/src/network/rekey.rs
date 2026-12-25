//! The post-quantum rekey of version 3 in a round
//! (docs/PQ-REKEY-V3-DESIGN.md, sections 4.3 and 8.3): the carriers.
//!
//! An offer or an answer travels in a message of its own, a carrier: the
//! control block (which the ratchet writes, inside the AEAD) followed by a
//! `REKEY` payload that holds nothing. Nothing the user does makes one:
//! once per round, after the round's messages were processed and before the
//! outbox is published, each session is asked what its state calls for
//! ([`NetworkMessenger::rekey_pass`]).
//!
//! A carrier is an ordinary durable message: committed with the state
//! change it carries, retransmitted with the usual waits, recognised as a
//! duplicate by its id, answered with a receipt (`inbox::settle`) and gone
//! from the outbox on that receipt. What is its own:
//!
//! - **At most one carrier of a kind is pending per session, and the newest
//!   replaces**: the commit of a new offer gives up the carrier of the
//!   earlier one, and the same for answers (`Messenger::send_carrier`). So
//!   a contact that never acknowledges cannot fill the outbox.
//! - **A carrier the state no longer needs leaves the outbox**, receipt or
//!   not: an offer's once no offer is outstanding (its answer was
//!   accepted), an answer's once this responder holds no pending secret
//!   (the switch happened).
//! - **GONE abandons a named carrier** as it abandons a text
//!   (`inbox::settle`): its key is gone at the contact, so it would be sent
//!   until it is replaced. An abandoned offer stays outstanding in the
//!   state and is made again after a day; after an abandoned answer the
//!   responder keeps its secret, which the answer to the next offer
//!   replaces.
//!
//! A carrier is never made on a session that has not received (no offer is
//! due there and no answer owed), so never on a session the version floor
//! holds back.

use super::*;
use core_protocol::messaging::Carrier;
use wire::Prefix;

impl NetworkMessenger {
    /// The rekey pass of a round, over `sessions`: for each, the carriers
    /// its state no longer needs are given up, an answer is committed if
    /// one is owed, and an offer if one is due. `read_to_end` is whether
    /// this round read its mailbox to the end: an outstanding offer is not
    /// made again in a round that was cut short, since its answer may be
    /// waiting in the part not read.
    ///
    /// A failure is reported and leaves the round going, and the other
    /// sessions with it: the state says the same at the next round. (A
    /// commit whose outcome is unknown leaves its session unresolved; the
    /// next round recovers it first, as for any send.)
    pub(super) fn rekey_pass(&self, sessions: &[([u8; 32], u64)], read_to_end: bool, report: &mut SyncReport) {
        let now = self.this_second();
        for (peer, handle) in sessions {
            if let Err(e) = self.rekey_session(peer, *handle, now, read_to_end) {
                report.errors.push(format!("renewing a session's keys: {e}"));
            }
        }
    }

    fn rekey_session(&self, peer: &[u8; 32], handle: u64, now: u64, read_to_end: bool) -> Result<(), CoreError> {
        // The outbox is listed before the state is read. Rounds are not
        // serialized: a carrier another round commits after the listing is
        // not in it, so it is never given up here as unneeded; one it
        // commits before the listing is in the state read after it. A
        // second offer of a concurrent round is refused by the ratchet (not
        // due once one is outstanding), and that refusal is nothing to do.
        let pending = self.core.pending_outgoing_all(handle)?;
        let status = self.core.rekey_status(handle, now)?;
        for m in pending {
            let unneeded = match carrier_kind(&m.client_message_id) {
                Some(Prefix::Offer) => !status.offer_outstanding,
                Some(Prefix::Answer) => !status.pending_secret_held,
                _ => false,
            };
            if unneeded {
                self.core.abandon_outgoing(handle, m.message_id)?;
            }
        }
        // An answer is made only within the room for answers to the contact
        // (tracker R-97): the contact decides how many offers it makes, and
        // each answer is an envelope that counts for this device on the
        // relay. Without room the answer stays owed in the state, and the
        // next rounds ask again.
        if status.answer_owed && self.answer_room(handle) >= ANSWER_CARRIER_CHARGE {
            let payload = Payload::Rekey.encode_behind(Prefix::Answer)?;
            if self.core.send_carrier(handle, Carrier::Answer, &payload)?.is_some() {
                self.spend_room(handle, ANSWER_CARRIER_CHARGE);
            }
            crash_point("rekey_after_answer");
        }
        if status.offer_due && (read_to_end || !status.offer_outstanding) {
            // At most three offers unanswered, and the contact silent since a
            // third: the count has not set the note since an answer was last
            // accepted, so one that shows was set by the clock (or is left
            // from before that answer), and this offer ends what it says.
            // Dropped here, before the offer: the conversation may not be
            // updated before a fourth offer is out (a round that ends early,
            // another process), and the note would then pass for one set by
            // the count, which stays (tracker R-96). A failure is reported
            // and does not keep the offer from being made.
            let mut dropped = Ok(());
            if !status.overdue && !status.offered_past_overdue {
                #[cfg(test)]
                chat::test_hooks::before_note_drop();
                dropped = self.drop_rekey_note(peer);
            }
            // Making the offer clears "the contact was heard", so a rekey
            // overdue until now no longer reads as overdue after it: noted
            // for the conversation, which is updated after this pass
            // (tracker R-49). Read again after the drop: another round may
            // have heard the contact since, and set the note by the count.
            if self.core.rekey_status(handle, now)?.overdue {
                self.overdue_seen.lock().expect("overdue_seen").insert(handle);
            }
            let payload = Payload::Rekey.encode_behind(Prefix::Offer)?;
            self.core.send_carrier(handle, Carrier::Offer { now }, &payload)?;
            crash_point("rekey_after_offer");
            dropped?;
        }
        Ok(())
    }
}

/// Which kind of carrier the client id `id` names, if any.
pub(super) fn carrier_kind(id: &[u8]) -> Option<Prefix> {
    if id.starts_with(client_id::OFFER_CARRIER) {
        Some(Prefix::Offer)
    } else if id.starts_with(client_id::ANSWER_CARRIER) {
        Some(Prefix::Answer)
    } else {
        None
    }
}
