//! What one text costs on the relay: whether a round sends again a text
//! whose receipt already waits in the mailbox, and what the contact answers
//! to such a copy.
//!
//! A round (`NetworkMessenger::sync_round`) publishes twice: before it reads
//! the mailbox, only what the relay never accepted in this process
//! (`Publish::New`); after the read, everything due, repeats included
//! (`Publish::Due`). A pending text is due again when its wait has passed
//! (`outbox::due`: `retransmit_after` after the first send, then twice as
//! long each time). So a text whose receipt waits in the mailbox is read as
//! delivered before anything could send it again: one text and one receipt
//! are stored, and the contact sees no duplicate. Only after a round that
//! began its first publishing and did not reach its last one (its budget
//! ran out, or an error ended it) does the next round send repeats before
//! it reads (`tests::round_order`), as every round did before this order.
//!
//! The test devices of `net_harness` use a wait of 0, so they also send a
//! pending message again in the second publishing of the round that first
//! sent it, which a device with the app's wait (5 s) does not do in a round
//! shorter than its wait. Those repeats find the first copy still on the
//! relay, which stores a repeated envelope once; they are counted apart
//! (`same_round`), and `a_text_costs_the_same_with_a_wait_shorter_than_the_
//! pause` runs one text on a device with a real wait to show that the rest
//! of that text's cost is the same.
//!
//! When the app's next round comes is not one fixed pause
//! (`android/.../messaging/MessengerService.kt`, `syncLoop`): 30 s in the
//! background and 4 s on screen after a round that took nothing in, but
//! 1.5 s (`ACTIVE_DELAY_MS`) after a round that accepted or delivered
//! something or accepted a session, in the background too; the wait before
//! a repeat is 5 s (`ArciumCore.kt`). The cases here cover a next round
//! after the wait (wait 0, and 3 s with a pause of 3.1 s) and one before it
//! (`a_round_sooner_than_the_wait_sends_nothing_again`).

use std::collections::HashSet;
use std::time::Duration;

use super::net_harness::*;
use super::*;
use crate::network::wire::Envelope;
use crate::network::{NetworkMessenger, SyncReport};

/// One device and the log of every SEND request it made.
struct Phone {
    device: Device,
    log: SendLog,
    /// The wire bytes of the texts this device committed.
    texts: HashSet<Vec<u8>>,
    /// Every envelope it sent in an earlier round.
    sent_before: HashSet<Vec<u8>>,
}

/// SEND requests of one kind of message, by when the same bytes were sent
/// before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Sends {
    /// Never sent before.
    first: u32,
    /// Sent before in this same round (the round's second publishing).
    same_round: u32,
    /// Sent before in an earlier round.
    again: u32,
}

/// What the rounds counted so far sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cost {
    texts: Sends,
    /// The carriers of the session's rekey (`network::rekey`), which a
    /// long enough dialogue makes: offers and answers.
    carriers: Sends,
    /// Every other message: here, receipts (of texts and of carriers).
    receipts: Sends,
    /// Envelopes the relay stored as new ones: not a copy of one still in
    /// the recipient's mailbox.
    stored: u32,
    /// Messages the rounds counted reported as duplicates.
    duplicates: u32,
}

impl Cost {
    /// Every SEND request.
    fn requests(&self) -> u32 {
        let of = |s: Sends| s.first + s.same_round + s.again;
        of(self.texts) + of(self.carriers) + of(self.receipts)
    }
}

/// The length of a carrier's envelope (`wire`, docs/PQ-REKEY-V3-DESIGN.md
/// section 4.3): a text or a receipt here is a 256-byte envelope.
const CARRIER_ENVELOPE: usize = 2048;

fn key(d: &Device) -> [u8; 32] {
    d.pk.as_slice().try_into().unwrap()
}

/// A device whose pending messages wait `retransmit_after_ms` before they
/// are sent again (`Device::new` waits 0), reaching the relay through a log
/// of its SEND requests.
fn phone(relay: &str, byte: u8, retransmit_after_ms: u64) -> Phone {
    let log = SendLog::start(relay);
    let path = tempdir().unwrap().keep().join("db").to_str().unwrap().to_string();
    let core = ArciumCore::new(path.clone(), key32(byte)).unwrap();
    core.save_identity(Identity::generate()).unwrap();
    let net = NetworkMessenger::new(core.clone(), log.addr.clone(), retransmit_after_ms, 2000);
    let pk = core.contact_card().unwrap()[1..33].to_vec();
    let device = Device {
        path,
        byte,
        core,
        net,
        pk,
        accepted: std::sync::atomic::AtomicU32::new(0),
    };
    Phone {
        device,
        log,
        texts: HashSet::new(),
        sent_before: HashSet::new(),
    }
}

/// Two phones with an established session and nothing left to send or
/// fetch: what they sent to get there is not counted.
fn pair(relay: &str, retransmit_after_ms: u64) -> (Phone, Phone) {
    let (mut a, mut b) = (phone(relay, 1, retransmit_after_ms), phone(relay, 2, retransmit_after_ms));
    a.device.knows(&b.device);
    b.device.knows(&a.device);
    b.device.net.publish_prekeys().unwrap();
    a.device.net.start_session(b.device.pk.clone()).unwrap();
    // Long enough for any wait used here: the handshake and the OPEN are
    // confirmed. (No rekey is due this early: an offer needs 50 messages.)
    for _ in 0..40 {
        let quiet = [&a, &b].iter().fold(true, |quiet, p| {
            let r = p.device.sync();
            assert!(r.errors.is_empty(), "{:?}", r.errors);
            r.published == 0 && r.fetched == 0 && quiet
        });
        if quiet {
            break;
        }
        // Long enough for a handshake or OPEN sent again to be due; nothing
        // here needs a repeat to settle when the wait is long.
        std::thread::sleep(Duration::from_millis(retransmit_after_ms.min(3000) / 4));
    }
    for p in [&mut a, &mut b] {
        assert!(p.device.sync().published == 0, "settled");
        p.sent_before = p.log.envelopes().into_iter().collect();
    }
    (a, b)
}

/// Commits the text `app_id` from `from` to `to`; sends nothing.
fn say(from: &mut Phone, to: &Phone, app_id: &str) {
    let id = from.device.send(&to.device, app_id, app_id);
    let handle = core_crypto::session_handle::local_session_handle(&key(&to.device));
    let wire = from
        .device
        .core
        .pending_outgoing_all(handle)
        .unwrap()
        .into_iter()
        .find(|m| m.message_id == id)
        .expect("the text is pending")
        .wire;
    from.texts.insert(wire);
}

/// One `sync` of `of`, whose envelopes go to `to`; adds what it sent and
/// reported to `cost`.
fn round(relay: &relay::server::RelayHandle, of: &mut Phone, to: &Phone, cost: &mut Cost) -> SyncReport {
    let mut on_relay: HashSet<Vec<u8>> = relay.stored(&key(&to.device)).into_iter().map(|(_, e)| e).collect();
    let before = of.log.envelopes().len();
    let report = of.device.sync();
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    let mut this_round = HashSet::new();
    for envelope in of.log.envelopes().split_off(before) {
        let text = match Envelope::decode(&envelope) {
            Some(Envelope::Message { wire, .. }) => of.texts.contains(&wire),
            other => panic!("only messages are sent in these tests: {}", other.is_some()),
        };
        let sends = if text {
            &mut cost.texts
        } else if envelope.len() == CARRIER_ENVELOPE {
            &mut cost.carriers
        } else {
            &mut cost.receipts
        };
        if this_round.contains(&envelope) {
            sends.same_round += 1;
        } else if of.sent_before.contains(&envelope) {
            sends.again += 1;
        } else {
            sends.first += 1;
        }
        if on_relay.insert(envelope.clone()) {
            cost.stored += 1;
        }
        this_round.insert(envelope);
    }
    of.sent_before.extend(this_round);
    cost.duplicates += report.duplicates;
    report
}

/// What one text cost, and what the sender's round after the contact's
/// answer did.
#[derive(Debug, PartialEq, Eq)]
struct OneText {
    cost: Cost,
    /// The sender's one round after the contact accepted the text and sent
    /// its receipt: whether it stored the text on the relay again, ...
    stored_again: bool,
    /// ... and whether it read the receipt, so the text is delivered.
    delivered_in_that_round: bool,
    /// The contact's next round: the duplicates it reported and the
    /// receipts it sent.
    contact_then: (u32, u32),
}

/// A sends one text; A's round, B's round (accepts it, sends the receipt);
/// after `pause`, one round of A; then B's round, and rounds until nothing
/// moves.
fn one_text(retransmit_after_ms: u64, pause: Duration) -> OneText {
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (mut a, mut b) = pair(&addr, retransmit_after_ms);
    let mut cost = Cost::default();

    say(&mut a, &b, "one");
    let text = a.texts.iter().next().unwrap().clone();
    let on_relay = |to: &Phone| stored_messages(&relay, &to.device).contains(&text);
    round(&relay, &mut a, &b, &mut cost);
    assert!(on_relay(&b));
    let r = round(&relay, &mut b, &a, &mut cost);
    assert_eq!((r.accepted, r.duplicates), (1, 0), "B accepted the text");
    assert!(!on_relay(&b), "B deleted the copy it accepted");
    assert_eq!(relay.stored(&key(&a.device)).len(), 1, "B's receipt waits for A");
    assert_eq!(a.device.undelivered(&b.device), 1);

    std::thread::sleep(pause);
    let r = round(&relay, &mut a, &b, &mut cost);
    let stored_again = on_relay(&b);
    let delivered_in_that_round = r.delivered == 1 && a.device.undelivered(&b.device) == 0;

    let others_before = cost.receipts;
    let r = round(&relay, &mut b, &a, &mut cost);
    assert_eq!(r.accepted, 0, "nothing new for B");
    let contact_then = (r.duplicates, cost.receipts.first - others_before.first);
    for _ in 0..4 {
        round(&relay, &mut a, &b, &mut cost);
        round(&relay, &mut b, &a, &mut cost);
    }
    assert_eq!(a.device.undelivered(&b.device), 0);
    assert_eq!(b.device.texts(&a.device), vec!["one"], "read once");
    assert_eq!(cost.receipts.again + cost.receipts.same_round, 0, "a receipt is sent once");
    assert_eq!(cost.carriers, Sends::default(), "no rekey within one text");
    relay.stop();
    OneText {
        cost,
        stored_again,
        delivered_in_that_round,
        contact_then,
    }
}

/// One text, test devices (wait 0). The sender's round after the
/// contact's answer reads the receipt before it could send the text again:
/// one text and one receipt stored, no duplicate, no second receipt. The
/// second request for the text is the same-round repeat of the test
/// devices, which finds the first copy on the relay.
#[test]
fn a_delivered_text_is_not_sent_again_once_its_receipt_waits() {
    let seen = one_text(0, Duration::ZERO);
    eprintln!("one text, wait 0: {seen:?}");
    assert_eq!(
        seen,
        OneText {
            cost: Cost {
                texts: Sends {
                    first: 1,
                    same_round: 1,
                    again: 0,
                },
                carriers: Sends::default(),
                receipts: Sends {
                    first: 1,
                    same_round: 0,
                    again: 0,
                },
                stored: 2,
                duplicates: 0,
            },
            stored_again: false,
            delivered_in_that_round: true,
            contact_then: (0, 0),
        }
    );
    assert_eq!(seen.cost.requests(), 3);
}

/// The same with a real wait, as the app has one, and a next round that
/// comes after it (in the app: a wait of 5 s, and 30 s to the next round in
/// the background after a round that took nothing in; here a wait of 3 s and
/// a pause of 3.1 s): two envelopes stored, as with the test devices, and
/// without their same-round repeat.
#[test]
fn a_text_costs_the_same_with_a_wait_shorter_than_the_pause() {
    let seen = one_text(3000, Duration::from_millis(3100));
    eprintln!("one text, wait 3 s, pause 3.1 s: {seen:?}");
    let least = Cost {
        texts: Sends {
            first: 1,
            same_round: 0,
            again: 0,
        },
        carriers: Sends::default(),
        receipts: Sends {
            first: 1,
            same_round: 0,
            again: 0,
        },
        stored: 2,
        duplicates: 0,
    };
    assert_eq!(seen.cost, least);
    assert!(!seen.stored_again && seen.delivered_in_that_round);
    assert_eq!(seen.contact_then, (0, 0));
}

/// And with the next round sooner than the wait (in the app: 4 s on screen
/// after a quiet round, and 1.5 s after a round that accepted or delivered
/// something, on screen or in the background): nothing is sent again, the
/// receipt is read, and one text and one receipt were all.
#[test]
fn a_round_sooner_than_the_wait_sends_nothing_again() {
    let seen = one_text(60_000, Duration::ZERO);
    eprintln!("one text, wait 60 s, no pause: {seen:?}");
    assert_eq!(
        seen,
        OneText {
            cost: Cost {
                texts: Sends {
                    first: 1,
                    same_round: 0,
                    again: 0,
                },
                carriers: Sends::default(),
                receipts: Sends {
                    first: 1,
                    same_round: 0,
                    again: 0,
                },
                stored: 2,
                duplicates: 0,
            },
            stored_again: false,
            delivered_in_that_round: true,
            contact_then: (0, 0),
        }
    );
}

/// The rekey state of the session of `d` with `peer` (`RekeyStatus`).
fn rekey(d: &Phone, peer: &Phone) -> core_protocol::messaging::RekeyStatus {
    let handle = core_crypto::session_handle::local_session_handle(&key(&peer.device));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    d.device.core.rekey_status(handle, now).unwrap()
}

/// How many rekeys the session of `d` with `peer` has completed.
fn epoch(d: &Phone, peer: &Phone) -> u32 {
    rekey(d, peer).pq_epoch
}

/// A dialogue of 20 texts each way, the two devices taking rounds in turn,
/// each committing one text before its round, as two phones whose every
/// round finds the last text's wait over (test devices: wait 0). Every
/// envelope the relay took is counted and compared with the least that
/// delivers the dialogue: one text and one receipt per message (and per
/// rekey carrier). The relay stores exactly that least, and neither device
/// sees a duplicate.
///
/// The session renews its keys once in this dialogue (an offer and its
/// answer: two carriers), and nothing of a renewal is left open at the end.
/// The initiator counts every ratchet message it sends or receives, and
/// offers after 50 (`REKEY_AFTER_MESSAGES`, `DoubleRatchet::offer_due`). In
/// the order before, each repeated text drew a second receipt, a ratchet
/// message of its own that the initiator counts (sent or received; a
/// repeated text is read as a duplicate from stored records and not
/// counted), so the same dialogue reached
/// 50 sooner (the first offer in the 9th exchange, not the 13th) and a
/// second time in the last exchange: that second renewal was offered and
/// answered, its secret still held unmixed when the dialogue ended (four
/// carriers, one rekey completed; seen by tracing the state per exchange,
/// not kept as a test).
#[test]
fn a_dialogue_with_every_round_past_the_wait_stores_each_message_once() {
    const EACH_WAY: u32 = 20;
    let relay = start_relay();
    let addr = relay.addr().to_string();
    let (mut a, mut b) = pair(&addr, 0);
    let mut cost = Cost::default();
    for i in 0..EACH_WAY {
        say(&mut a, &b, &format!("a{i}"));
        round(&relay, &mut a, &b, &mut cost);
        say(&mut b, &a, &format!("b{i}"));
        round(&relay, &mut b, &a, &mut cost);
    }
    // The rounds that follow the last text, until two in a row move nothing.
    let mut closing = 0;
    loop {
        let moved = |r: SyncReport| r.published + r.fetched > 0;
        let (ra, rb) = (round(&relay, &mut a, &b, &mut cost), round(&relay, &mut b, &a, &mut cost));
        if !(moved(ra) | moved(rb)) {
            break;
        }
        closing += 1;
        assert!(closing < 10, "the dialogue does not settle");
    }
    for (from, to) in [(&a, &b), (&b, &a)] {
        assert_eq!(from.device.undelivered(&to.device), 0);
        assert_eq!(to.device.texts(&from.device).len(), EACH_WAY as usize, "each text read once");
    }
    let messages = 2 * EACH_WAY;
    const CARRIERS: u32 = 2;
    // A carrier arrives in the round its sender's text or answer does: one
    // receipt names both.
    let least = 2 * messages + CARRIERS;
    eprintln!(
        "dialogue of {messages} texts, wait 0: {cost:?}; requests {}, stored {}, least {least}; closing rounds {closing}; epochs {} {}",
        cost.requests(),
        cost.stored,
        epoch(&a, &b),
        epoch(&b, &a)
    );
    assert_eq!(
        cost,
        Cost {
            texts: Sends {
                first: messages,
                same_round: messages,
                again: 0,
            },
            // A carrier is committed after the mailbox is read and first
            // sent by the round's second publishing, so it has no same-round
            // repeat; its receipt is read before it could be sent again.
            carriers: Sends {
                first: CARRIERS,
                same_round: 0,
                again: 0,
            },
            receipts: Sends {
                first: messages,
                same_round: 0,
                again: 0,
            },
            stored: least,
            duplicates: 0,
        }
    );
    // Without the same-round repeats of the test devices: what the relay
    // stored, the least.
    assert_eq!(cost.requests() - cost.texts.same_round, least);
    // The renewal completed on both sides, nothing of another is open, and
    // the texts after it were delivered (above).
    assert_eq!((epoch(&a, &b), epoch(&b, &a)), (1, 1), "one rekey, completed on both sides");
    for (d, peer) in [(&a, &b), (&b, &a)] {
        let s = rekey(d, peer);
        assert!(
            !(s.offer_outstanding || s.answer_owed || s.pending_secret_held || s.overdue),
            "{s:?}"
        );
    }
    relay.stop();
}
