//! The post-quantum rekey of version 3 through the durable layer
//! (`docs/PQ-REKEY-V3-DESIGN.md`, sections 8.2, 9 and 15): every step here
//! loads the session from its stored record and commits the next one, so an
//! offer, an answer and a switch pass through `SESSION_CHECKPOINT_V2` and
//! `RATCHET_STATE_V3` each time.
//!
//! - an offer, an answer and a switch, and a second rekey;
//! - a carrier is refused unless the state calls for it, and its client id
//!   is made from its message id;
//! - the newest carrier of a kind replaces the earlier one in one commit;
//! - the rows of the design's section 9 that the durable layer decides;
//! - a failed commit, an unknown commit outcome and a process death at each
//!   of offer, answer and switch;
//! - random loss, reordering, repeats and forgeries.

use super::*;
use core_crypto::ratchet::{REKEY_AFTER_SECS, REOFFER_AFTER_SECS};

/// The session's start, as the tests' sessions are made.
pub(super) const T0: u64 = SESSION_START;
pub(super) const WEEK: u64 = REKEY_AFTER_SECS;
const DAY: u64 = REOFFER_AFTER_SECS;
/// The client id prefixes of the two kinds of carrier, as the network layer
/// would choose them.
const OFFER: &[u8] = b"qo";
const ANSWER: &[u8] = b"qa";
/// What a carrier holds after its control block.
const FILL: &[u8] = b"carrier payload";

/// A text from Alice that Bob accepts; it then leaves her outbox, as on
/// his receipt.
fn ab(p: &mut Peers, text: &[u8]) {
    let m = p.alice_sends(text);
    assert_eq!(*accepted(p.bob_receives(&m.wire).unwrap()).plaintext, text);
    assert!(p.am.acknowledge_outgoing(&mut p.a, ALICE_HANDLE, &m.message_id).unwrap());
}

/// The same from Bob to Alice.
fn ba(p: &mut Peers, text: &[u8]) {
    let m = p.bob_sends(text);
    assert_eq!(*accepted(p.alice_receives(&m.wire).unwrap()).plaintext, text);
    assert!(p.bm.acknowledge_outgoing(&mut p.b, BOB_HANDLE, &m.message_id).unwrap());
}

/// Both sides have received: an offer can become due.
fn warm(p: &mut Peers) {
    ab(p, b"hi");
    ba(p, b"yo");
}

fn a_status(p: &mut Peers, now: u64) -> RekeyStatus {
    p.am.rekey_status(&mut p.a, p.alice_pk, ALICE_HANDLE, now).unwrap()
}

fn b_status(p: &mut Peers) -> RekeyStatus {
    p.bm.rekey_status(&mut p.b, p.bob_pk, BOB_HANDLE, 0).unwrap()
}

fn try_offer(p: &mut Peers, now: u64) -> Result<OutgoingMessage, MessagingError> {
    p.am.send_carrier(&mut p.a, p.alice_pk, ALICE_HANDLE, Carrier::Offer { now }, OFFER, FILL)
}

fn try_answer(p: &mut Peers) -> Result<OutgoingMessage, MessagingError> {
    p.bm.send_carrier(&mut p.b, p.bob_pk, BOB_HANDLE, Carrier::Answer, ANSWER, FILL)
}

pub(super) fn offer(p: &mut Peers, now: u64) -> Result<OutgoingMessage, MessagingError> {
    try_offer(p, now)
}

pub(super) fn answer(p: &mut Peers) -> Result<OutgoingMessage, MessagingError> {
    try_answer(p)
}

/// `(Alice's, Bob's)` count of mixing root steps, read from the stores.
fn epochs(p: &mut Peers) -> (u32, u32) {
    let a = Messenger::new().load(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap().0.pq_epoch();
    let b = Messenger::new().load(&mut p.b, p.bob_pk, BOB_HANDLE).unwrap().0.pq_epoch();
    (a, b)
}

/// The stored session record of Bob (with Alice).
fn bob_record(p: &Peers) -> Vec<u8> {
    p.b.get(&session_storage_key(&p.alice_pk)).unwrap()
}

/// The stored session record of Alice (with Bob).
fn alice_record(p: &Peers) -> Vec<u8> {
    p.a.get(&session_storage_key(&p.bob_pk)).unwrap()
}

/// The pending outgoing messages of `list` whose client id starts with
/// `prefix`.
fn carriers(list: Vec<OutgoingMessage>, prefix: &[u8]) -> Vec<OutgoingMessage> {
    list.into_iter().filter(|m| m.client_message_id.starts_with(prefix)).collect()
}

/// The three exchanges after an accepted answer: Alice's next chain is an
/// ordinary one (the answer came in the message that caused her step), which
/// Bob reads by his second attempt and keeps his secret; then Bob's message
/// makes Alice's step with the secret held, which mixes her new sending
/// chain; then her message makes Bob's.
fn turn_to_switch(p: &mut Peers, before: u32) {
    ab(p, b"one");
    assert_eq!(epochs(p), (before, before));
    assert!(b_status(p).pending_secret_held, "the fallback keeps the secret");
    ba(p, b"two");
    assert_eq!(epochs(p), (before + 1, before), "the initiator mixes its sending chain");
    assert!(!a_status(p, 0).pending_secret_held);
    ab(p, b"three");
    assert_eq!(epochs(p), (before + 1, before + 1), "the responder mixes its receiving chain");
    assert!(!b_status(p).pending_secret_held);
}

/// A whole rekey from an offer made at `now`.
fn full_rekey(p: &mut Peers, now: u64, before: u32) {
    let o = try_offer(p, now).unwrap();
    assert_eq!(*accepted(p.bob_receives(&o.wire).unwrap()).plaintext, FILL);
    let a = try_answer(p).unwrap();
    assert_eq!(*accepted(p.alice_receives(&a.wire).unwrap()).plaintext, FILL);
    turn_to_switch(p, before);
}

// ── Offer, answer, switch ─────────────────────────────────────────────────

#[test]
fn an_offer_an_answer_and_a_switch_commit_through_the_store() {
    let mut p = memory_peers();
    warm(&mut p);
    let now = T0 + WEEK;
    assert!(!a_status(&mut p, now - 1).offer_due, "a second before the week is over");
    let s = a_status(&mut p, now);
    assert_eq!(s.protocol_version, 3);
    assert!(s.has_received && s.offer_due);
    assert!(!s.offer_outstanding && !s.pending_secret_held && !s.answer_owed && !s.overdue);

    let o = try_offer(&mut p, now).unwrap();
    assert_eq!(o.client_message_id, [OFFER, &o.message_id[..]].concat());
    assert_eq!(o.message_id, message_id(&o.wire));
    let s = a_status(&mut p, now);
    assert!(s.offer_outstanding && !s.offer_due);
    assert!(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap() == vec![o.clone()]);

    // The layers above see the payload only, never the control block.
    assert_eq!(*accepted(p.bob_receives(&o.wire).unwrap()).plaintext, FILL);
    let s = b_status(&mut p);
    assert!(s.answer_owed && !s.pending_secret_held);
    let a = try_answer(&mut p).unwrap();
    assert_eq!(a.client_message_id, [ANSWER, &a.message_id[..]].concat());
    let s = b_status(&mut p);
    assert!(!s.answer_owed && s.pending_secret_held);

    assert_eq!(*accepted(p.alice_receives(&a.wire).unwrap()).plaintext, FILL);
    let s = a_status(&mut p, now);
    assert!(s.pending_secret_held && !s.offer_outstanding && !s.offer_due);
    assert_eq!(epochs(&mut p), (0, 0), "nothing has switched yet");

    turn_to_switch(&mut p, 0);
    // The next messages decrypt, both ways.
    ba(&mut p, b"four");
    ab(&mut p, b"five");

    // A second rekey, a week after the first offer.
    assert!(!a_status(&mut p, now + WEEK - 1).offer_due);
    full_rekey(&mut p, now + WEEK, 1);
    ba(&mut p, b"six");
    assert_eq!(epochs(&mut p), (2, 2));
}

#[test]
fn a_carrier_is_refused_unless_the_state_calls_for_it() {
    let mut p = memory_peers();
    let no_offer = |r: Result<OutgoingMessage, MessagingError>| {
        assert!(matches!(r, Err(MessagingError::Ratchet(RatchetError::NoOfferDue))), "{r:?}")
    };
    let no_answer = |r: Result<OutgoingMessage, MessagingError>| {
        assert!(matches!(r, Err(MessagingError::Ratchet(RatchetError::NoAnswerOwed))), "{r:?}")
    };
    // A session that has not received makes no offer, whatever the clock.
    no_offer(try_offer(&mut p, T0 + 10 * WEEK));
    warm(&mut p);
    let before = (alice_record(&p), bob_record(&p));
    no_offer(try_offer(&mut p, T0 + WEEK - 1));
    no_answer(try_answer(&mut p));
    // Only the initiator offers, only the responder answers.
    no_offer(p.bm.send_carrier(&mut p.b, p.bob_pk, BOB_HANDLE, Carrier::Offer { now: T0 + WEEK }, OFFER, FILL));
    no_answer(p.am.send_carrier(&mut p.a, p.alice_pk, ALICE_HANDLE, Carrier::Answer, ANSWER, FILL));
    // The prefix is 1 to 32 bytes: the message id follows it.
    assert_eq!(MAX_CARRIER_ID_PREFIX_LEN, 32);
    for prefix in [&[][..], &[b'q'; 33][..]] {
        assert!(matches!(
            p.am.send_carrier(&mut p.a, p.alice_pk, ALICE_HANDLE, Carrier::Offer { now: T0 + WEEK }, prefix, FILL),
            Err(MessagingError::InvalidClientMessageId)
        ));
    }
    // Nothing was written by any of them.
    assert_eq!((alice_record(&p), bob_record(&p)), before);
    assert!(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap().is_empty());
    assert!(p.bm.pending_outgoing(&p.b, BOB_HANDLE).unwrap().is_empty());
    // And the longest prefix is accepted.
    let o = p
        .am
        .send_carrier(&mut p.a, p.alice_pk, ALICE_HANDLE, Carrier::Offer { now: T0 + WEEK }, &[b'q'; 32], FILL)
        .unwrap();
    assert_eq!(o.client_message_id.len(), MAX_CLIENT_MESSAGE_ID_LEN);
}

/// Design 8.3: at most one carrier of a kind is pending, and the newest
/// replaces. The earlier one leaves the outbox in the commit of the new one
/// and reads abandoned; a text pending beside them is not touched.
#[test]
fn a_new_carrier_gives_up_the_earlier_one_of_its_kind_in_the_same_commit() {
    let mut p = memory_peers();
    warm(&mut p);
    let text = p.alice_sends(b"a text nobody acknowledged");
    let now = T0 + WEEK;
    let first = try_offer(&mut p, now).unwrap();
    assert!(!a_status(&mut p, now + DAY - 1).offer_due, "an outstanding offer waits a day");
    assert!(a_status(&mut p, now + DAY).offer_due);
    let second = try_offer(&mut p, now + DAY).unwrap();
    let ids = |list: Vec<OutgoingMessage>| list.into_iter().map(|m| m.message_id).collect::<Vec<_>>();
    assert_eq!(
        ids(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap()),
        vec![text.message_id, second.message_id],
        "the first offer's carrier is gone, the text and the new carrier stay"
    );
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, &first.client_message_id).unwrap(),
        Some(SendOutcome::Abandoned { message_id: first.message_id })
    );
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, &second.client_message_id).unwrap(),
        Some(SendOutcome::AlreadyPending(second.clone()))
    );
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, &text.client_message_id).unwrap(),
        Some(SendOutcome::AlreadyPending(text.clone()))
    );

    // The same for answers. Bob answers the first offer; the answer never
    // arrives; he gets the second offer and answers that.
    accepted(p.bob_receives(&text.wire).unwrap());
    accepted(p.bob_receives(&first.wire).unwrap());
    let a1 = try_answer(&mut p).unwrap();
    accepted(p.bob_receives(&second.wire).unwrap());
    assert!(b_status(&mut p).answer_owed);
    let a2 = try_answer(&mut p).unwrap();
    assert_eq!(ids(p.bm.pending_outgoing(&p.b, BOB_HANDLE).unwrap()), vec![a2.message_id]);
    assert_eq!(
        p.bm.prior_send(&mut p.b, &p.alice_pk, &a1.client_message_id).unwrap(),
        Some(SendOutcome::Abandoned { message_id: a1.message_id })
    );
    // An offer's carrier and an answer's are of different kinds: an answer
    // gives up no offer. (Alice's second offer is still pending.)
    assert_eq!(carriers(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap(), OFFER).len(), 1);

    // The answer to the replaced offer arrives late: ignored, since it is
    // not the outstanding one. The answer to the second is accepted, and
    // the rekey completes with the secret both hold.
    assert_eq!(*accepted(p.alice_receives(&a1.wire).unwrap()).plaintext, FILL);
    let s = a_status(&mut p, now + DAY);
    assert!(s.offer_outstanding && !s.pending_secret_held);
    accepted(p.alice_receives(&a2.wire).unwrap());
    assert!(a_status(&mut p, now + DAY).pending_secret_held);
    turn_to_switch(&mut p, 0);
}

// ── Design section 9 ──────────────────────────────────────────────────────

/// A carrier that arrives after later messages, twice, or after a newer one
/// was answered.
#[test]
fn late_repeated_and_overtaken_carriers() {
    let mut p = memory_peers();
    warm(&mut p);
    let now = T0 + WEEK;
    let o = try_offer(&mut p, now).unwrap();
    // Later messages of the same chain arrive first: the control block is
    // applied whenever its message is accepted, here from a skipped key.
    let later = p.alice_sends(b"later");
    accepted(p.bob_receives(&later.wire).unwrap());
    assert!(!b_status(&mut p).answer_owed);
    accepted(p.bob_receives(&o.wire).unwrap());
    assert!(b_status(&mut p).answer_owed);
    // A carrier that arrives twice is a duplicate by its id, and touches
    // nothing.
    let record = bob_record(&p);
    assert!(matches!(p.bob_receives(&o.wire).unwrap(), Received::Duplicate { .. }));
    assert_eq!(bob_record(&p), record);

    // An older offer after a newer one was answered: ignored (rule B).
    let o2 = try_offer(&mut p, now + DAY).unwrap();
    let o3 = try_offer(&mut p, now + 2 * DAY).unwrap();
    accepted(p.bob_receives(&o3.wire).unwrap());
    let a3 = try_answer(&mut p).unwrap();
    accepted(p.bob_receives(&o2.wire).unwrap());
    let s = b_status(&mut p);
    assert!(!s.answer_owed && s.pending_secret_held, "the older offer changes nothing");
    assert!(matches!(try_answer(&mut p), Err(MessagingError::Ratchet(RatchetError::NoAnswerOwed))));
    accepted(p.alice_receives(&a3.wire).unwrap());
    turn_to_switch(&mut p, 0);
}

/// A forged message, with a body or a header changed, fails every attempt
/// and leaves the stored record byte for byte as it was, also while a secret
/// is pending, when a message under a new ratchet key is tried twice.
#[test]
fn a_forged_message_changes_nothing_also_while_a_secret_is_pending() {
    let mut p = memory_peers();
    warm(&mut p);
    let o = try_offer(&mut p, T0 + WEEK).unwrap();
    // A forged offer carrier: nothing owed afterwards.
    let mut forged = o.wire.clone();
    *forged.last_mut().unwrap() ^= 1;
    let record = bob_record(&p);
    assert!(matches!(p.bob_receives(&forged), Err(MessagingError::Ratchet(RatchetError::Decryption))));
    assert_eq!(bob_record(&p), record);
    assert!(!b_status(&mut p).answer_owed);
    accepted(p.bob_receives(&o.wire).unwrap());
    let a = try_answer(&mut p).unwrap();
    accepted(p.alice_receives(&a.wire).unwrap());

    // Bob holds the secret. A message "of Alice" under a ratchet key he has
    // not seen costs him two attempts; both fail, and nothing is kept.
    let genuine = p.alice_sends(b"one");
    let mut new_key = genuine.wire.clone();
    new_key[0] ^= 1;
    let record = bob_record(&p);
    assert!(matches!(p.bob_receives(&new_key), Err(MessagingError::Ratchet(RatchetError::Decryption))));
    let mut body = genuine.wire.clone();
    *body.last_mut().unwrap() ^= 1;
    assert!(matches!(p.bob_receives(&body), Err(MessagingError::Ratchet(RatchetError::Decryption))));
    assert_eq!(bob_record(&p), record, "the pending secret and the epoch are as they were");
    assert!(b_status(&mut p).pending_secret_held);
    // The genuine message, an ordinary chain: read by the second attempt.
    assert_eq!(*accepted(p.bob_receives(&genuine.wire).unwrap()).plaintext, b"one");
    assert!(b_status(&mut p).pending_secret_held);
    // The same on the initiator: a forged copy of the message that will
    // make her switch leaves her secret in place.
    let two = p.bob_sends(b"two");
    let mut forged = two.wire.clone();
    *forged.last_mut().unwrap() ^= 1;
    let record = alice_record(&p);
    assert!(matches!(p.alice_receives(&forged), Err(MessagingError::Ratchet(RatchetError::Decryption))));
    assert_eq!(alice_record(&p), record);
    assert!(a_status(&mut p, 0).pending_secret_held);
    accepted(p.alice_receives(&two.wire).unwrap());
    ab(&mut p, b"three");
    assert_eq!(epochs(&mut p), (1, 1));
}

/// A message far ahead in a new chain while the responder holds a secret
/// (tracker R-14): the far receive runs the two attempts, and reads an
/// ordinary chain by the second and a mixed chain by the first.
#[test]
fn a_far_message_is_read_while_a_secret_is_pending() {
    use core_crypto::ratchet::MAX_SKIP;
    let mut p = memory_peers();
    warm(&mut p);
    let o = try_offer(&mut p, T0 + WEEK).unwrap();
    accepted(p.bob_receives(&o.wire).unwrap());
    let a = try_answer(&mut p).unwrap();
    accepted(p.alice_receives(&a.wire).unwrap());
    // Alice's next chain is an ordinary one. Bob gets only a message far
    // ahead in it.
    let far = |p: &mut Peers| {
        let mut last = None;
        for _ in 0..MAX_SKIP + 2 {
            last = Some(p.alice_sends(b"far"));
        }
        last.unwrap()
    };
    let m = far(&mut p);
    assert!(p.bm.needs_far_skip(&mut p.b, p.bob_pk, BOB_HANDLE, &m.wire).unwrap());
    let record = bob_record(&p);
    assert!(matches!(p.bob_receives(&m.wire), Err(MessagingError::Ratchet(RatchetError::SkipLimit))));
    assert_eq!(bob_record(&p), record);
    accepted(p.bm.receive_far(&mut p.b, p.bob_pk, BOB_HANDLE, &m.wire).unwrap());
    assert!(b_status(&mut p).pending_secret_held, "an ordinary chain: the secret stays");
    assert_eq!(epochs(&mut p), (0, 0));
    // Bob writes; Alice's step mixes her sending chain; Bob again gets only
    // a message far ahead in it, now a mixed chain.
    ba(&mut p, b"two");
    assert_eq!(epochs(&mut p), (1, 0));
    let m = far(&mut p);
    assert!(matches!(p.bob_receives(&m.wire), Err(MessagingError::Ratchet(RatchetError::SkipLimit))));
    accepted(p.bm.receive_far(&mut p.b, p.bob_pk, BOB_HANDLE, &m.wire).unwrap());
    assert_eq!(epochs(&mut p), (1, 1));
    ba(&mut p, b"three");
    ab(&mut p, b"four");
}

/// A session that is replaced starts again at epoch 0 with no rekey state,
/// and the carriers of the old one go with its outbox when the caller gives
/// its pending messages up.
#[test]
fn a_new_session_with_the_peer_starts_at_epoch_zero() {
    let mut p = memory_peers();
    warm(&mut p);
    full_rekey(&mut p, T0 + WEEK, 0);
    let o = try_offer(&mut p, T0 + 2 * WEEK).unwrap();
    assert!(a_status(&mut p, T0 + 2 * WEEK).offer_outstanding);
    // A reset: the pending messages are given up, the session retired, and
    // a new one made.
    for m in p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap() {
        assert!(p.am.abandon_outgoing(&mut p.a, ALICE_HANDLE, &m.message_id).unwrap());
    }
    p.am.retire_session(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap();
    let fresh = pair();
    let mut session = fresh.alice;
    session.ad = [p.alice_pk, p.bob_pk].concat();
    session.peer_identity_pk = p.bob_pk;
    p.am.create_session(&mut p.a, p.alice_pk, new_session(ALICE_HANDLE, session, SessionRole::Initiator))
        .unwrap();
    let s = a_status(&mut p, T0 + 2 * WEEK);
    assert!(!s.offer_outstanding && !s.pending_secret_held && !s.offer_due && !s.has_received);
    assert_eq!(Messenger::new().load(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap().0.pq_epoch(), 0);
    assert!(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap().is_empty());
    assert_eq!(
        p.am.prior_send(&mut p.a, &p.bob_pk, &o.client_message_id).unwrap(),
        Some(SendOutcome::Abandoned { message_id: o.message_id })
    );
}

// ── Failed commits and unknown outcomes ───────────────────────────────────

const FAULTS: [CommitFault; 3] = [CommitFault::NotCommitted, CommitFault::UnknownStored, CommitFault::UnknownLost];

/// What a faulted commit must report, and, after an unknown outcome, that
/// the session refuses the next call until it is recovered; whether the
/// store kept the commit.
fn after_fault<T: std::fmt::Debug>(
    fault: CommitFault,
    result: Result<T, MessagingError>,
    recover: impl FnOnce() -> Option<Recovery>,
) -> bool {
    match fault {
        CommitFault::NotCommitted => {
            assert!(matches!(result, Err(MessagingError::NotCommitted(_))), "{result:?}");
            assert_eq!(recover(), None, "not unresolved");
            false
        }
        CommitFault::UnknownStored | CommitFault::UnknownLost => {
            assert!(matches!(result, Err(MessagingError::OutcomeUnknown { .. })), "{result:?}");
            let stored = matches!(fault, CommitFault::UnknownStored);
            let recovery = recover().expect("unresolved until recovered");
            assert_eq!(recovery.artifact_committed, stored);
            assert_eq!(recovery.stored_generation == recovery.attempted_generation, stored);
            stored
        }
    }
}

/// An offer whose commit fails or has an unknown outcome: the store holds
/// the offer and its carrier, or neither, and what happens next is read
/// from the state. Either way one offer is made and the rekey completes.
#[test]
fn a_failed_or_unknown_commit_of_an_offer_leaves_the_offer_and_its_carrier_or_neither() {
    for fault in FAULTS {
        let mut p = memory_peers();
        warm(&mut p);
        let now = T0 + WEEK;
        test_hooks::inject(fault);
        let result = try_offer(&mut p, now);
        if !matches!(fault, CommitFault::NotCommitted) {
            assert!(matches!(try_offer(&mut p, now), Err(MessagingError::Unresolved { .. })));
        }
        let stored = after_fault(fault, result, || p.am.recover(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap());
        let s = a_status(&mut p, now);
        assert_eq!((s.offer_outstanding, s.offer_due), (stored, !stored), "{fault:?}");
        let pending = carriers(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap(), OFFER);
        assert_eq!(pending.len(), usize::from(stored), "{fault:?}");
        let o = match pending.into_iter().next() {
            Some(o) => o,
            None => try_offer(&mut p, now).unwrap(),
        };
        accepted(p.bob_receives(&o.wire).unwrap());
        let a = try_answer(&mut p).unwrap();
        accepted(p.alice_receives(&a.wire).unwrap());
        turn_to_switch(&mut p, 0);
    }
}

#[test]
fn a_failed_or_unknown_commit_of_an_answer_leaves_the_secret_and_its_carrier_or_neither() {
    for fault in FAULTS {
        let mut p = memory_peers();
        warm(&mut p);
        let o = try_offer(&mut p, T0 + WEEK).unwrap();
        accepted(p.bob_receives(&o.wire).unwrap());
        test_hooks::inject(fault);
        let result = try_answer(&mut p);
        if !matches!(fault, CommitFault::NotCommitted) {
            assert!(matches!(try_answer(&mut p), Err(MessagingError::Unresolved { .. })));
        }
        let stored = after_fault(fault, result, || p.bm.recover(&mut p.b, p.bob_pk, BOB_HANDLE).unwrap());
        let s = b_status(&mut p);
        assert_eq!((s.pending_secret_held, s.answer_owed), (stored, !stored), "{fault:?}");
        let pending = carriers(p.bm.pending_outgoing(&p.b, BOB_HANDLE).unwrap(), ANSWER);
        assert_eq!(pending.len(), usize::from(stored), "{fault:?}");
        let a = match pending.into_iter().next() {
            Some(a) => a,
            None => try_answer(&mut p).unwrap(),
        };
        accepted(p.alice_receives(&a.wire).unwrap());
        turn_to_switch(&mut p, 0);
    }
}

/// The switch itself is a receive on each side: the initiator's step that
/// mixes its sending chain, and the responder's first attempt. A commit of
/// either that fails or is lost leaves the epoch and the secret as they
/// were, and the message is received again; one that was stored is a
/// duplicate afterwards.
#[test]
fn a_failed_or_unknown_commit_of_a_switch_keeps_the_secret_or_the_new_epoch() {
    for fault in FAULTS {
        for on_initiator in [true, false] {
            let mut p = memory_peers();
            warm(&mut p);
            let o = try_offer(&mut p, T0 + WEEK).unwrap();
            accepted(p.bob_receives(&o.wire).unwrap());
            let a = try_answer(&mut p).unwrap();
            accepted(p.alice_receives(&a.wire).unwrap());
            ab(&mut p, b"one");
            let two = p.bob_sends(b"two");
            let (m, stored) = if on_initiator {
                test_hooks::inject(fault);
                let result = p.alice_receives(&two.wire);
                let stored =
                    after_fault(fault, result, || p.am.recover(&mut p.a, p.alice_pk, ALICE_HANDLE).unwrap());
                assert_eq!(epochs(&mut p).0, u32::from(stored), "{fault:?}");
                assert_eq!(a_status(&mut p, 0).pending_secret_held, !stored);
                (two.clone(), stored)
            } else {
                accepted(p.alice_receives(&two.wire).unwrap());
                let three = p.alice_sends(b"three");
                test_hooks::inject(fault);
                let result = p.bob_receives(&three.wire);
                let stored = after_fault(fault, result, || p.bm.recover(&mut p.b, p.bob_pk, BOB_HANDLE).unwrap());
                assert_eq!(epochs(&mut p).1, u32::from(stored), "{fault:?}");
                assert_eq!(b_status(&mut p).pending_secret_held, !stored);
                (three, stored)
            };
            let again = if on_initiator { p.alice_receives(&m.wire) } else { p.bob_receives(&m.wire) }.unwrap();
            assert_eq!(matches!(again, Received::Duplicate { .. }), stored, "{fault:?}");
            if on_initiator {
                ab(&mut p, b"three");
            }
            assert_eq!(epochs(&mut p), (1, 1), "{fault:?} on_initiator={on_initiator}");
            ba(&mut p, b"four");
            ab(&mut p, b"five");
        }
    }
}

// ── Real process deaths ───────────────────────────────────────────────────

#[cfg(unix)]
mod killed {
    use super::super::crash::{fixture, run_child};
    use super::*;

    /// A process killed inside the commit of an offer or of an answer, or
    /// right after it: the store holds the control block's state and its
    /// carrier, or neither, and the rekey completes from what it holds.
    #[test]
    fn a_process_killed_at_an_offer_or_an_answer_leaves_all_or_nothing() {
        for point in ["before_commit", "after_commit", "after_return"] {
            for scenario in ["offer", "answer"] {
                let dir = tempfile::tempdir().unwrap();
                let fx = fixture(dir.path());
                let now = T0 + WEEK;
                {
                    let mut p = fx.peers();
                    warm(&mut p);
                    if scenario == "answer" {
                        let o = try_offer(&mut p, now).unwrap();
                        accepted(p.bob_receives(&o.wire).unwrap());
                    }
                }
                run_child(&fx, scenario, point);
                let mut p = fx.peers();
                let committed = point != "before_commit";
                let what = format!("{scenario} {point}");
                if scenario == "offer" {
                    let s = a_status(&mut p, now);
                    assert_eq!((s.offer_outstanding, s.offer_due), (committed, !committed), "{what}");
                    let pending = carriers(p.am.pending_outgoing(&p.a, ALICE_HANDLE).unwrap(), OFFER);
                    assert_eq!(pending.len(), usize::from(committed), "{what}");
                    let o = match pending.into_iter().next() {
                        Some(o) => o,
                        None => try_offer(&mut p, now).unwrap(),
                    };
                    accepted(p.bob_receives(&o.wire).unwrap());
                } else {
                    let s = b_status(&mut p);
                    assert_eq!((s.pending_secret_held, s.answer_owed), (committed, !committed), "{what}");
                    assert_eq!(
                        carriers(p.bm.pending_outgoing(&p.b, BOB_HANDLE).unwrap(), ANSWER).len(),
                        usize::from(committed),
                        "{what}"
                    );
                }
                let a = match carriers(p.bm.pending_outgoing(&p.b, BOB_HANDLE).unwrap(), ANSWER).into_iter().next() {
                    Some(a) => a,
                    None => try_answer(&mut p).unwrap(),
                };
                accepted(p.alice_receives(&a.wire).unwrap());
                turn_to_switch(&mut p, 0);
            }
        }
    }

    /// A process killed between the answer and the switch, and inside the
    /// receive that makes the switch on either side: the secret was
    /// committed with the message that carried it, and the switch is whole
    /// or absent.
    #[test]
    fn a_process_killed_at_a_switch_keeps_the_secret_or_the_new_epoch() {
        for point in ["before_commit", "after_commit", "after_return"] {
            for scenario in ["alice_receive", "receive"] {
                let dir = tempfile::tempdir().unwrap();
                let fx = fixture(dir.path());
                let wire = {
                    let mut p = fx.peers();
                    warm(&mut p);
                    let o = try_offer(&mut p, T0 + WEEK).unwrap();
                    accepted(p.bob_receives(&o.wire).unwrap());
                    let a = try_answer(&mut p).unwrap();
                    accepted(p.alice_receives(&a.wire).unwrap());
                    ab(&mut p, b"one");
                    let two = p.bob_sends(b"two");
                    if scenario == "alice_receive" {
                        two.wire
                    } else {
                        accepted(p.alice_receives(&two.wire).unwrap());
                        p.alice_sends(b"three").wire
                    }
                };
                // The stores were closed and are opened again: the secrets
                // of both sides were committed with their carriers.
                {
                    let mut p = fx.peers();
                    assert!(b_status(&mut p).pending_secret_held);
                    assert_eq!(a_status(&mut p, 0).pending_secret_held, scenario == "alice_receive");
                }
                std::fs::write(dir.path().join("wire"), &wire).unwrap();
                run_child(&fx, scenario, point);
                let mut p = fx.peers();
                let committed = point != "before_commit";
                let what = format!("{scenario} {point}");
                let on_initiator = scenario == "alice_receive";
                let (epoch, held) = if on_initiator {
                    (epochs(&mut p).0, a_status(&mut p, 0).pending_secret_held)
                } else {
                    (epochs(&mut p).1, b_status(&mut p).pending_secret_held)
                };
                assert_eq!((epoch, held), (u32::from(committed), !committed), "{what}");
                let again = if on_initiator { p.alice_receives(&wire) } else { p.bob_receives(&wire) }.unwrap();
                assert_eq!(matches!(again, Received::Duplicate { .. }), committed, "{what}");
                if on_initiator {
                    ab(&mut p, b"three");
                }
                assert_eq!(epochs(&mut p), (1, 1), "{what}");
                ba(&mut p, b"four");
            }
        }
    }
}

// ── Random loss, reordering, repeats and forgeries ────────────────────────

/// SplitMix64: the same sequence for the same seed, on every platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A message on the simulated network.
struct InFlight {
    to_bob: bool,
    wire: Vec<u8>,
    /// What its receiver must read: its payload.
    payload: Vec<u8>,
    delivered: bool,
}

/// The network of the design's executable sketch
/// (`docs/pq-rekey-v3-models/sim_v3.py`) over the durable layer: two
/// devices that write to each other, a clock that moves by hours (and
/// sometimes back), offers and answers made whenever the state calls for
/// one, and a network that delivers in any order, delivers again, drops for
/// good and forges. With the sketch's assertions: a genuine message never
/// fails on its first delivery and is accepted once; a forgery leaves the
/// stored record as it was; and once everything outstanding was delivered
/// and the conversation turned a few times, both sides have made the same
/// number of mixing steps and hold no unused secret.
///
/// What this adds to the ratchet-level run of `core-crypto`: every step
/// goes through the stored record, and the clock steps backwards.
#[test]
fn random_networks_never_lose_a_genuine_message_or_split_the_epoch() {
    let mut total = (0u32, 0u32, 0u32, 0u32);
    for seed in 0..40u64 {
        let mut rng = Rng(seed);
        let mut p = memory_peers();
        let mut now = T0;
        let mut net: Vec<InFlight> = Vec::new();
        let mut counter = 0u32;
        let send = |p: &mut Peers, net: &mut Vec<InFlight>, to_bob: bool, counter: &mut u32| {
            *counter += 1;
            let payload = format!("text {counter}").into_bytes();
            let m = if to_bob { p.alice_sends(&payload) } else { p.bob_sends(&payload) };
            net.push(InFlight { to_bob, wire: m.wire, payload, delivered: false });
        };
        // What a round does: an offer if one is due, an answer if one is owed.
        let carriers_due = |p: &mut Peers, net: &mut Vec<InFlight>, now: u64, total: &mut (u32, u32, u32, u32)| {
            if a_status(p, now).offer_due {
                let o = try_offer(p, now).unwrap();
                net.push(InFlight { to_bob: true, wire: o.wire, payload: FILL.to_vec(), delivered: false });
                total.0 += 1;
            }
            if b_status(p).answer_owed {
                let a = try_answer(p).unwrap();
                net.push(InFlight { to_bob: false, wire: a.wire, payload: FILL.to_vec(), delivered: false });
                total.1 += 1;
            }
        };
        let deliver = |p: &mut Peers, m: &mut InFlight| {
            let result = if m.to_bob { p.bob_receives(&m.wire) } else { p.alice_receives(&m.wire) };
            match result.unwrap_or_else(|e| panic!("seed {seed}: a genuine message failed: {e:?}")) {
                Received::Accepted(got) => {
                    assert!(!m.delivered, "seed {seed}: accepted twice");
                    assert_eq!(*got.plaintext, m.payload, "seed {seed}");
                    m.delivered = true;
                }
                Received::Duplicate { .. } => assert!(m.delivered, "seed {seed}: a first delivery read as a repeat"),
            }
        };
        // Alice opens, as an initiator does.
        send(&mut p, &mut net, true, &mut counter);
        for _ in 0..250 {
            match rng.below(100) {
                0..=24 => send(&mut p, &mut net, true, &mut counter),
                25..=49 => {
                    // Bob can write once he has received.
                    if b_status(&mut p).has_received {
                        send(&mut p, &mut net, false, &mut counter)
                    }
                }
                50..=84 if !net.is_empty() => {
                    // Any message ever sent: late, again, out of order.
                    let at = rng.below(net.len());
                    // Bob cannot read anything before Alice's first message
                    // made his receiving chain's first step out of order;
                    // every message carries what he needs, so any order works.
                    deliver(&mut p, &mut net[at]);
                }
                85..=89 if !net.is_empty() => {
                    // Dropped for good, if it was never delivered.
                    let at = rng.below(net.len());
                    if !net[at].delivered {
                        net.remove(at);
                    }
                }
                90..=94 if !net.is_empty() => {
                    // A forgery of a message on the network: a changed body,
                    // or a changed ratchet key.
                    let at = rng.below(net.len());
                    let mut wire = net[at].wire.clone();
                    let flip = if rng.below(2) == 0 { 0 } else { wire.len() - 1 };
                    wire[flip] ^= 1;
                    let before = (alice_record(&p), bob_record(&p));
                    let result = if net[at].to_bob { p.bob_receives(&wire) } else { p.alice_receives(&wire) };
                    assert!(result.is_err(), "seed {seed}: a forgery was accepted");
                    assert_eq!((alice_record(&p), bob_record(&p)), before, "seed {seed}: a forgery changed a record");
                    total.2 += 1;
                }
                _ => {
                    // The clock: hours forward, sometimes days, sometimes back.
                    now = match rng.below(10) {
                        0 => now.saturating_sub(3 * 3600 * (1 + rng.below(40)) as u64),
                        1 => now + DAY * (1 + rng.below(9)) as u64,
                        _ => now + 3600 * (1 + rng.below(30)) as u64,
                    };
                }
            }
            if rng.below(4) == 0 {
                carriers_due(&mut p, &mut net, now, &mut total);
            }
        }
        // Everything outstanding arrives, in order, and the conversation
        // turns until nothing is left to switch.
        for _ in 0..4 {
            carriers_due(&mut p, &mut net, now, &mut total);
            for m in net.iter_mut().filter(|m| !m.delivered) {
                deliver(&mut p, m);
            }
            send(&mut p, &mut net, true, &mut counter);
            for m in net.iter_mut().filter(|m| !m.delivered) {
                deliver(&mut p, m);
            }
            send(&mut p, &mut net, false, &mut counter);
        }
        for m in net.iter_mut().filter(|m| !m.delivered) {
            deliver(&mut p, m);
        }
        let (a, b) = epochs(&mut p);
        assert_eq!(a, b, "seed {seed}: the two sides made different numbers of mixing steps");
        total.3 += a;
    }
    // The runs exercised what they are for.
    let (offers, answers, forgeries, switches) = total;
    assert!(offers > 40 && answers > 20 && forgeries > 100 && switches > 20, "{total:?}");
}
