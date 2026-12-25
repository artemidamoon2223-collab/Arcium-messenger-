# Before the contact confirms: the message dead end and the hold — design

**Status: a design. When it was written nothing here was implemented; since
then option D1, the withdrawal notice, has been (`docs/NET-MESSAGING.md`,
section 6, "Withdrawal notice (reason 5)"). For anything else, read the
code.** Written on the Owner's
order of 2026-12-17 in the Builder chat "Arcium 1.18". It covers two topics
because both live in one place of the program: a session this device
started that the contact has not yet confirmed.

1. **The dead end**: two phones that stop exchanging messages for good,
   found by the long two-phone test (`crates/mobile-ffi/src/tests/soak.rs`)
   and recorded in the continuity journal (entries D-416 and D-421 on the
   `continuity` branch, not in this repository's tree).
2. **The hold** for every new session: send nothing but the handshake and
   its OPEN message until the contact confirms the session, which would
   narrow tracker row R-84 (`docs/SECURITY-FINDINGS.md`, "Update
   2026-12-17"). The hold is already written for another purpose and is
   inert in this build (`docs/PQ-VERSION-FLOOR-DESIGN.md`, section 5).

The Owner's questions are **Р93–Р96** (section 10); Р92 is the last one
taken (journal entry D-422). **The Owner answered on 2026-12-17: Р93 а,
Р94 в, Р95 а, Р96 а**, the recommended option of each: the dead end is
fixed by D1 (section 3.4); there is no hold, and R-84 is to be recorded in
the tracker as a known limitation by a separate PR (section 5); D1 comes
as its own code PR; that PR adds a small ProVerif model of D1's notice
(section 6). Any code that follows is a separate task on the
Owner's word: a dead-end fix or the hold changes what a device sends and
when (protocol behaviour), so it is expected to be **rung 4** (`CLAUDE.md`,
«Ревью и CI»), with Arcium 2.

Written against `main` `c195997c35342a9d4de354863f27776ded2d0b72`; every
repository `path:line` below was read at that commit. Labels:
`SOURCE_VERIFIED` (read in the source), `RUNTIME_VERIFIED` (observed in a
run), `INFERRED` (reasoned, not observed), `NOT_VERIFIED` (not checked, with
the reason).

**What was run, and where.** Every experiment ran in a disposable copy of
that commit, outside this repository's history, and none of its code is
committed (the Owner's order). It held: trace prints; a switch that turns
the hold on for every session (two variants, section 4.1); four switchable
prototypes of dead-end fixes (section 3.4); one measuring test. Each result
quoted below names its run. A prototype that passes a seed shows that the
idea can close that path, not that the prototype is correct: the prototypes
skip durability, crashes and older builds.

## 0. In one paragraph

The dead end is reached without any attacker: phone A has started its own
session when the first message of a session of phone B reaches it, so A
shows a conflict; A's user presses Resolve, A drops its own session and
waits for B's; B gives its session up by a reset, before or after that
Resolve; B then accepts A's handshake, still on the relay, and believes the
conversation is fine. A keeps B's messages unread, and B keeps sending them,
for as long as both run (sections 2 and 3). Three fixes closed all
ten recorded seeds in prototypes: **D1** (Resolve also tells B, which then
starts again), **D2** (Resolve keeps A's own session until one of the two
sessions wins) and **D3** (A restarts by itself after a while; this goes
against the Owner's decision that only the user starts a reset). The hold
would keep a new session's texts on the phone until the contact answers. It
leaves the dead end as it is (6 of the 10 seeds still fail with it), costs
one more round trip with the relay before the first text after every new
session, and turns "the contact reads it when they next open the app" into
"the sender must open the app again too". It narrows R-84 to nothing sent
before confirmation, unless the contact's identity secret is stolen (or a
quantum computer is at hand) while such a session is still waiting
(section 4.4); but R-84 needs a wrongly pinned card, which already gives an
attacker more (R-84, "Why LOW"). The recommendation: D1 for the dead
end, and no hold for now, with R-84 accepted as a known limitation
(section 10).

## 1. Scope and sources

In scope: `crates/mobile-ffi/src/network/` (chat, inbox, outbox,
refusals), the session start in `crates/mobile-ffi/src/network.rs`, the hold
in `crates/mobile-ffi/src/messaging_api.rs` and `version_floor.rs`, the
refusal format in `crates/mobile-ffi/src/handshake.rs`, the session removal
in `crates/core-protocol/src/messaging/removal.rs`, the chat banners in the
Android app, `docs/NET-MESSAGING.md`, `docs/SESSION-RECOVERY-OPTIONS.md`,
`docs/PQ-VERSION-FLOOR-DESIGN.md` section 5, tracker row R-84, and the
ProVerif models in `docs/pq-handshake-v2-proverif/`.

Out of scope: the handshake's cryptography itself, the ratchet, the relay's
code (read only through `docs/NET-MESSAGING.md`), and any change to the
tracker (a tracker change is a separate PR, `repo-change-protocol` §9).

## 2. How the program behaves now

### 2.1 A new session, and what "confirmed" means

- The chat layer starts a session with `start_session`
  (`crates/mobile-ffi/src/network.rs:528-563`): it fetches the contact's
  bundle, checks it against the pinned card (`:543-547`) and commits the
  session together with its first message, an OPEN control message whose
  id names the handshake (`:548-561`). The OPEN carries no user text
  (`Payload::Open`, `:551`). `SOURCE_VERIFIED`
- **Confirmed** means the session has received and authenticated a message
  from the contact (`has_received`; `outbox.rs:9-15`). The contact makes
  its session from the handshake and the OPEN (`inbox.rs:63`, `:127`) and
  answers the OPEN with a receipt (`inbox.rs:466-472`); that receipt
  confirms the initiator's session. `SOURCE_VERIFIED`
- A round on the phone is one call of `sync_conversations`
  (`network/chat.rs:1299-1305`): one relay sync, and a second one in the
  same round if a session was started or a text committed
  (`chat.rs:1352`, `:1442-1448`). `SOURCE_VERIFIED`

### 2.2 What an unconfirmed session sends

- While unconfirmed, the outbox resends the handshake on the retransmission
  schedule (`outbox.rs:146-160`; the wait doubles up to `RETRANSMIT_CAP`,
  five minutes, `network.rs:324-326`). `SOURCE_VERIFIED`
- Then it sends every pending message of the session: the OPEN and every
  text (the loop at `outbox.rs:175-228`). Apart from texts the user
  cancelled (`:176-183`), messages too large to send (`:209-213`) and
  checks of when to send (the retransmission wait `:188`, the round budget
  `:140`, `:191`), the only filter on which messages may go is the hold
  (`:174`, `:184`), and the hold never applies in this build: `hold()` returns `None` at once
  when the build knows one version (`messaging_api.rs:264-268`), and this
  build knows version 3 only (`version_floor.rs:50-53`); even in a
  two-version build only a session below the own version is held
  (`version_floor.rs:215-217`). `docs/NET-MESSAGING.md:18-21` says the same.
  `SOURCE_VERIFIED`
- A text the user writes is queued in the chat record and committed to the
  session at the next `refresh` when a session can send it
  (`chat.rs:1888-1906`); with no session it waits, shown `Queued`
  (`chat.rs:1914-1918`). `SOURCE_VERIFIED`
- Receipts and GONE messages leave the outbox as soon as the relay has
  accepted them; they are never retransmitted (`outbox.rs:219-227`).
  `SOURCE_VERIFIED`

### 2.3 Two sessions at once: conflict and Resolve

- A handshake from the contact that arrives beside this device's own
  unconfirmed session is only recorded (`inbox.rs:48-49`). A conflict is
  flagged when the contact's first message under that handshake
  authenticates beside the own session (`inbox.rs:217-226`).
  `SOURCE_VERIFIED`
- Only the device with the greater identity key can resolve
  (`chat.rs:1145-1147`). `resolve_session_conflict` sets
  `FLAG_ACCEPT_ONLY`, a wait that "never expires" (`chat.rs:1154-1155`),
  and gives up the own session: its texts are marked not delivered and the
  session is removed (`chat.rs:1156`, `retire_unconfirmed_session`
  `:1459-1461`, `retire_session_texts` `:1487`), together with the
  contact's handshake recorded beside it (`Removal::Unconfirmed`:
  `chat.rs:1534`, `removal.rs:161-176`); a reset uses the other kind of
  removal, which keeps that record (`chat.rs:1535-1548`,
  `removal.rs:167`). From then on the device
  starts no session for this contact (`chat.rs:1405-1406`) and waits for
  the contact's. The flag clears once a session the contact holds exists
  (`chat.rs:1376`) or on a reset (doc at `chat.rs:61-69`).
  `SOURCE_VERIFIED`
- A message under a session this device does not have is kept in the
  mailbox and tried again every round (`inbox.rs:179`,
  `Err(CoreError::NoSession { .. }) => Ok(Fate::Keep)`). `SOURCE_VERIFIED`

### 2.4 Reset and restart (option B)

- `reset_session` (`chat.rs:1188-1217`) gives up the session and its texts
  and asks for a new session (`restart_requested`, `chat.rs:1215`); it
  works with no session too. Only the user starts it: "Owner decision
  2026-11-18: only the user starts it" (`docs/NET-MESSAGING.md:1730-1731`).
  The proposal had also allowed a device to start one itself after a
  period without progress (`docs/SESSION-RECOVERY-OPTIONS.md:163-165`);
  the Owner chose otherwise (`:138`). `SOURCE_VERIFIED`
- The contact's new handshake beside an established session is recorded
  (`inbox.rs:56`) and replaces the session once its first message
  authenticates (`inbox.rs:140-153`, `accept_restart` `:143`).
  `SOURCE_VERIFIED`

### 2.5 Refusals

- A device that cannot answer a handshake sends a refusal:
  `HANDSHAKE_REFUSAL_V1`, the two identity keys, a hash naming the
  handshake, a reason byte (1–4) and a MAC keyed by a static DH of the two
  identity keys (`handshake.rs:279-300`, reasons `:314-323`). An unknown
  reason byte is not read (`handshake.rs:345-353`). `SOURCE_VERIFIED`
- Refusals are queued in memory, at most one per contact per
  `REFUSAL_INTERVAL`, ten minutes (`refusals.rs:43-60`,
  `network.rs:315`). `SOURCE_VERIFIED`
- The initiator acts on a refusal only for its own unconfirmed session
  whose handshake the refusal names (`refusals.rs:181-197`), and then gives
  that session up and starts a new one (`restart_after_refusal`,
  `chat.rs:651-678`): the old session's texts are shown not delivered
  (`chat.rs:656`). `SOURCE_VERIFIED`
- The app has no "decline" button: a contact refuses only automatically,
  for the reasons above. `INFERRED` (no such call found in the chat API or
  the screens read; not searched exhaustively).

### 2.6 When rounds run on the phone

A round runs at once when the user sends; after a round in which something
arrived, again after 1.5 s; otherwise after 4 s while the app is on screen,
or 30 s in the background. In the background rounds run only if the user
turned background receive on; without it nothing runs there and messages
wait on the relay
(`android/app/src/main/kotlin/com/arcium/messenger/messaging/MessengerService.kt:85-95`,
`:312`;
`android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundRules.kt:50`,
`:58`). `SOURCE_VERIFIED`

### 2.7 What the user sees

Banners (`android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatScreen.kt:310-322`):
a conflict ("Resolve it here: your unsent messages will be marked not
delivered…", `:312-315`); `AwaitingPeer` "Waiting for X to accept the secure
session." (`:320`), shown while the own session is unconfirmed;
`AwaitingPeerSession` "Waiting for X's secure session." (`:321`), shown with
no session and `FLAG_ACCEPT_ONLY` set (`chat.rs:2038-2045`). Text labels
(`ChatScreen.kt:345-350`): `Queued`, "Not sent yet" (committed, not yet
sent), "Sent to relay", "Delivered", "Not delivered". `SOURCE_VERIFIED`

## 3. The dead end

### 3.1 What the test sees

Ten seeds of the long test end the same way: phone A `AwaitingPeerSession`,
phone B `Established`, and the test's calm phase never settles. Reproduced
on `c195997` in a release build with the command of `soak.rs:72-73`
(`SOAK_SEED=<n> [SOAK_KEEP=<list>] cargo test -p mobile-ffi --release
soak_one -- --ignored --nocapture`). `RUNTIME_VERIFIED` for all ten.

| Seed | Source | Shortest event list (`SOAK_KEEP`) | Cause traced |
|---|---|---|---|
| 1179 | D-416 | `29,176,193,199,200,201,202,212,213,216,222` | yes (B: reset, of a session a restart after a refusal had started) |
| 2729 | D-416 | `55,56,60,382,385,386` | yes (B: reset) |
| 3103 | D-416 | `120,201,207,208,229,235,237,238` | yes (B: reset, after A's Resolve) |
| 12358 | D-421 | `31,73,199,208,278,280,298` | yes (B: reset) |
| 12816 | D-421 | `1,2,6,8,28,157,240,247` | yes (B: reset) |
| 13682, 14073, 15134, 15762, 18857 | D-421 | whole seed | no: same end state, cause `INFERRED` the same |

### 3.2 The cause, observed

Traced with debug prints in the disposable copy for the five seeds marked
"yes" (`RUNTIME_VERIFIED`). In all five:

1. B starts a session S_B (in 1179 by a restart after a refusal) and later
   gives it up by a reset: S_B is removed and its texts are retired.
2. A has started its own session S_A when B's first message under S_B
   reaches it. A reads its mailbox only in its own rounds; in four seeds
   that round came after B's reset (in 2729 the test also held the
   delivery to A). In 3103 the test held A's envelopes to B, so the two
   had simply started at the same time, and B reset only later. The
   message authenticates beside S_A: A flags a conflict
   (`inbox.rs:217-226`).
3. A's user presses Resolve (the test's user does whenever the app offers
   it, `soak.rs:16-17`, `:830-837`). A retires S_A, with B's handshake
   recorded beside it (section 2.3), and waits for B's session with
   `FLAG_ACCEPT_ONLY`, which never expires (`chat.rs:1154-1156`). B's reset
   of step 1 came before this Resolve in four seeds and after it in 3103.
4. B, which has no session, takes S_A's handshake and OPEN, still on the
   relay, makes a responder session, and shows `Established`
   (`inbox.rs:63`; `crates/mobile-ffi/src/responder.rs:173`).
5. B's messages are under S_A, which A no longer has: A keeps them in its
   mailbox (`inbox.rs:179`), and B keeps retransmitting its texts, which
   are never acknowledged, so this lasts as long as both phones run
   (the relay itself drops an envelope after seven days,
   `docs/NET-MESSAGING.md:410-413`). A starts nothing
   (`chat.rs:1405-1406`), and nothing tells B: S_A's handshake is no longer
   sent, and B's session is confirmed, so B sends no handshake either
   (`outbox.rs:146-147`).

Seed 2729, the shortest, has six events (D-416: "reset A, reset B, round B,
A holds, reset B, round A", where "A holds" holds deliveries to A): B starts
S_B and resets it before A starts S_A. Each phone ends holding, or waiting
for, the session the other gave up. Sending more does not help; a Reset on
either phone does (D-416; `chat.rs:1188-1217`).

### 3.3 Corrections to D-416 and to the documents

- D-416 named B's removal of the handshake recorded beside its session
  (`removal.rs:161-176`) as part of the cause. It is not needed for the
  dead end: in 2729 B gave S_B up before A started S_A, so it had no such
  record (`RUNTIME_VERIFIED`, the order of events in the trace), and a
  reset keeps that record anyway (section 2.3). In 1179 the removal does
  happen, at the restart after the refusal, but B later records A's
  handshake afresh and accepts it (trace); that the removal does not
  change the outcome there is `INFERRED`.
- D-416 took the trigger to be the restart after a refusal (from the 1179
  trace). In all five traced seeds, 1179 included, the session whose first
  message raised A's conflict was given up by a reset; in 1179 that
  session had been started by the restart. `RUNTIME_VERIFIED`
- `docs/NET-MESSAGING.md:1566-1581` ties the dead end to a replayed
  handshake and first message and lists what it needs beyond the replay.
  Here no replay and no attacker are involved: ordinary timing (a message
  waits for the other phone's next round) plus the user pressing Resolve
  reach it. Seed 2729's six events are three resets, two rounds and one
  held delivery (D-416), with no duplicate and no replay.
  `RUNTIME_VERIFIED`. The text at `docs/NET-MESSAGING.md:1709-1718`
  ("Resolving a false conflict is not harmless…") describes this end state
  correctly but only for a replay. Correcting those lines, and the tracker's R-13
  text, belongs to whichever fix is chosen (D5 does only that).

### 3.4 The options

Five options. D1–D4 were prototyped behind switches in the disposable copy
and each run on the ten seeds (with the switches compiled in but off, all
ten fail as before). `RUNTIME_VERIFIED` for the seed results; the rest of
each row is `INFERRED` unless it cites a line.
A 20-minute run of the long test with D1, D2 and D3 each switched on, and
one with none (one thread each, seeds from 20000, 240 to 242 scenarios
each), ended `0 failed, 0 hung` for all four (`RUNTIME_VERIFIED`): the
prototypes broke nothing those scenarios reached, and those runs did not
meet the dead end at all, even without a fix.

| Option | Idea | Seeds closed (prototype) | Wire format | Storage | Main risk |
|---|---|---|---|---|---|
| **D1 withdraw** (D-416: "make resolve or reset tell the peer") | On Resolve, A tells B that S_A is given up; B, if it holds a session made from S_A's handshake, starts again as a reset does | 10 of 10 | a new refusal reason byte, under which two fields change meaning | a record of the notice to send on A; optionally a record of withdrawn handshakes on B | a new authenticated message that ends a session; B's unsent texts become "Not delivered" without B's user acting |
| **D2 park** | On Resolve, A keeps S_A instead of retiring it and accepts whichever of the two sessions comes first | 10 of 10 | none | none (an existing flag, new meaning) | a replayed old first message of B moves A to a session B gave up: both phones then show `Established` and the dead end is silent |
| **D3 timeout** (in `SESSION-RECOVERY-OPTIONS.md:163-165`, not chosen) | After a while with kept messages and no session, A lifts the wait and starts a session itself | 10 of 10 | none | a counter or time per contact | contradicts the Owner's decision that only the user starts a reset; a short bound makes new conflicts |
| **D4 answer** (D-416: "answer a first-shaped message that finds no session while only accepting") | A answers a kept message with a notice naming it; B starts again if it still sends that message | 1 of 10 | new refusal reason byte | as D1 | as built it fails: see below |
| **D5 documents and a hint** (D-416: "correct the document and tracker preconditions and show the user a hint") | Leave the program; correct the documents and the tracker; tell the user to press Reset | 0 (the dead end stays) | none | none | ordinary use keeps reaching it |

**D1 withdraw.** Prototype: at Resolve, A built a refusal-format notice
(`make_handshake_refusal`, `crates/mobile-ffi/src/lib.rs:905-928`) with a
new reason 6 (5 was the D4 prototype's) naming S_A's handshake H_A by
`sha256(handshake_identity(H_A))`
(`crates/mobile-ffi/src/prekeys.rs:43-50`), the value B stores for the
handshake its responder session came from (under the per-contact key of
`prekeys.rs:20-28`). B, on a valid notice, compared it with that record and,
only when its current session was a responder session (no handshake of its
own), ran `reset_session`; anything else it dropped. The notice was put once
into the in-memory refusal queue, bypassing its ten-minute and
one-per-contact checks. A design for the code needs more than that:
- the notice must not be limited by `REFUSAL_INTERVAL` or the
  one-per-contact queue (`refusals.rs:43-60`), and must survive a restart
  of the app: a durable "notice to send" record on A, resent on the
  retransmission schedule while A has no session with B;
- a notice that reaches B before S_A's handshake is dropped by the
  prototype, and B then still accepts S_A: B must either remember the
  withdrawn handshake (a durable record, bounded in time) and refuse it
  later, or A must keep resending until it holds a session. Seed 3103 is
  the case: at Resolve, B still held S_B, not a session made from S_A;
- the format changes meaning under reason 6: a refusal names `sha256` of
  the handshake bytes (`handshake.rs:290`, `lib.rs:916`), the notice names
  `sha256` of its `handshake_identity`; and the "refuser" and "initiator"
  fields (`handshake.rs:288-289`) carry A and B the other way round from a
  refusal, because opening requires the "initiator" to be the receiver
  (`handshake.rs:394`);
- older builds do not read reason 6 (`handshake.rs:345-353`) and keep
  today's dead end; a Reset still gets them out;
- authentication is the refusal's (a MAC under the static DH of the two
  identity keys, `handshake.rs:300-304`): only the holder of A's or B's
  identity secret can make one. The accepted-handshake record outlives the
  session (`prekeys.rs:26-27`), so after B's reset a replayed notice still
  matches it; B must therefore act only while its current session is a
  responder session made from the named handshake (the prototype checked
  this), and then a replay finds nothing to act on (`INFERRED`). A relay
  can withhold the notice: then today's dead end;
- B's device starts again without its user's action, as a consequence of
  A's user pressing Resolve. Whether that fits "only the user starts a
  reset" is the Owner's call (Р93).

**D2 park.** Prototype: Resolve sets the wait but keeps S_A; while it waits,
S_A commits no new texts and the chat shows `AwaitingPeerSession`; S_A's
handshake keeps being resent as for any unconfirmed session
(`outbox.rs:146-160`). If B's first message under the handshake recorded
beside S_A arrives again (B still waits on S_B), A retires S_A and takes the
message, which makes the responder session S_B. If B gave S_B up and accepts
S_A, B's receipt confirms S_A and the wait clears (`chat.rs:1376`). No new
message, no new record. What changes: texts committed to S_A before Resolve
are no longer marked not delivered at once (the banner's promise,
`ChatScreen.kt:312-315`, would change); they go if S_A wins and are marked
when A moves to S_B. The risk: while A waits, the conflict check is
skipped, and a captured old first message of B under a session B gave up
(the replay of `docs/NET-MESSAGING.md:1566-1581`) moves A to it; B, holding
S_A, cannot read A, and both phones show `Established`. `INFERRED`, not
tested. D2 also needs the chat to show `AwaitingPeerSession` while a
session exists: today that state is shown only with no session
(`chat.rs:2040-2042`); with one, it is `AwaitingPeer` or a conflict
(`:2049-2057`).

**D3 timeout.** Prototype: while A waits with `FLAG_ACCEPT_ONLY` and keeps
messages that find no session, three such rounds in a row lift the wait and
ask for a new session (`restart_requested`, `chat.rs:541-545`). It works on
all ten seeds, but it is the automatic reset the Owner ruled out on
2026-11-18 (`docs/NET-MESSAGING.md:1729-1730`). A real bound would have to
outlast a genuine but delayed session of B, at least two retransmission
caps (ten minutes, `network.rs:324-326`), or the device would start a new
session beside it and raise a new conflict.

**D4 answer.** Prototype: A, while waiting with `FLAG_ACCEPT_ONLY`,
answered every kept no-session message (broader than D-416's "first-shaped"
message) with a notice naming its hash; B started again if it still had that
message to send. It closed one seed (15134). It failed for two reasons
seen in the traces: the message A keeps is usually B's receipt, which left B's outbox
the moment the relay took it (`outbox.rs:219-227`), so B has nothing to
match; and the refusal interval and queue (`refusals.rs:43-60`) blocked the
notice (1179: never queued; 2729, 3103, 12358, 12816: queued only once).
Naming B's session instead of one message might work; it was not built.

**D5 documents and a hint.** Correct `docs/NET-MESSAGING.md:1566-1581` and
`:1709-1718` (no replay is needed), the tracker's R-13 text (a separate
tracker PR), and add to the `AwaitingPeerSession` banner a hint to press
Reset when nothing happens. The dead end stays a known limitation with a
manual way out (`docs/NET-MESSAGING.md:1729-1734`).

## 4. The hold for every new session

### 4.1 What changes

Today a new session sends its handshake, then the OPEN and every text
(section 2.2). With the hold it sends only the handshake and the OPEN until
the contact confirms it; then the rest, in order. This applies to every
session a device starts through `start_session`: the first contact, the
session after each reset, after a refusal, and after the switch to version
3. A responder session is confirmed when it is made, since it was made from
the contact's first message (`has_received`; `inbox.rs:63`, `:127`), so the
hold never touches it (`INFERRED`; seen in the runs: the contact's replies
were never held). Two variants were measured:

- **H1, the hold as written.** Turn on the existing filter
  (`outbox.rs:163-185`, `messaging_api.rs:264-280`) for every session the
  device started with an OPEN, whatever its version: `held()` would read
  "not confirmed" instead of "not confirmed and below the own version"
  (`version_floor.rs:215-217`), and the one-version early return
  (`messaging_api.rs:266-268`) would go. Texts are committed as today and
  wait in the outbox, shown "Not sent yet". If the contact refuses, they are
  shown "Not delivered" as today, but they never left the phone. The
  hold's own tests run under a test-only two-version build
  (`crates/mobile-ffi/src/tests/version_floor.rs:368`, `:632`, `:678`);
  `:706` pins that a session at the build's own version is not held, which
  H1 and H2 reverse.
- **H2, the hold in the queue.** As H1, and in addition `refresh` does not
  commit a queued text while the session is held (the condition at
  `chat.rs:1888`): texts stay `Queued`, not encrypted, until the session is
  confirmed. A refused session then has nothing to give up but its OPEN,
  and the texts go out on the next session (`restart_after_refusal`'s own
  doc: "Texts not yet committed go out in the new session",
  `chat.rs:646`). The same holds at Resolve: nothing is marked not
  delivered, the texts wait for the contact's session. This is the
  friendlier behaviour that `docs/PQ-VERSION-FLOOR-DESIGN.md:294-298` left
  out because carrying committed texts over needs new send records; H2
  never commits them, so it needs none.

Neither variant changes a wire format or a stored record format. Both need a
decision on the raw path: `establish_session_initiator` makes a session with
no OPEN and the raw `send_message` refuses while a session is held
(`messaging_api.rs:597-601`), so under the hold that path could send
nothing. The experiment left such sessions unheld. The app's screens do not
use that path; it is reached from
`android/app/src/main/kotlin/com/arcium/messenger/data/MessageRepository.kt:156`,
which only a unit test and instrumentation tests construct (`INFERRED` from a search of
`android/app/src`).

### 4.2 What it costs

Measured with a test written for this (not committed): two phones and a
relay in one process (the `mobile-ffi` test harness), rounds alternating
between the phones, counting rounds until the text shows on the receiver
and until the sender reads `Delivered`. `RUNTIME_VERIFIED` (one run of each
mode; the harness repeats in practice but not by guarantee, since keys are
new in every run, `soak.rs:19-26`; the raw output is quoted in the pull
request that added this document).

| Case | Now | H1 (outbox) | H2 (queue) |
|---|---|---|---|
| First text, both online, sender's round first: shown after | sender 1 + receiver 1 rounds | 2 + 2 | 2 + 2 |
| … sender sees `Delivered` after | 2 + 1 | 3 + 2 | 3 + 2 |
| First text, receiver's round first: shown after | 1 + 2 | 2 + 3 | 2 + 3 |
| A later text on a confirmed session | 1 + 1 | 1 + 1 | 1 + 1 |
| First text after a reset | as the first contact | as the first contact | as the first contact |
| Sender writes, runs 3 rounds, closes the app; receiver alone | shown in the receiver's first round | never in 5 receiver rounds (text "Not sent yet"); after the sender's next round, 1 + 1 more | as H1 (text `Queued`) |
| Refused first contact (two writers, one one-time prekey) | final in 2 rounds; the refused text "Sent to relay", then "Not delivered" | "Not sent yet", then "Not delivered"; it never left | `Queued`, then delivered on the next session; final in 4 rounds |

In time (`INFERRED` from section 2.6): with both apps on screen, the extra
round trip is one more round on each phone, a few seconds. With background
receive on, up to about 30 s more per side. Without it, the cost is the
"sender closes the app" row: the first text after every new session waits on
the sender's phone until the sender opens the app again after the contact
answered, and the contact sees it only at their next round after that.
Today it waits on the relay and the contact reads it on their own.

The long test with the hold switched on for every session found nothing
new (25 minutes, 2 threads, seeds from 10000; `RUNTIME_VERIFIED`):
H1 `SOAK DONE 651 scenarios (400 steps each) in 1501 s; 0 failed, 0 hung,
0 panics off the scenarios' threads`; H2 `SOAK DONE 633 scenarios (400
steps each) in 1504 s; 0 failed, 0 hung, 0 panics off the scenarios'
threads`.

### 4.3 What the user sees when the contact does not confirm

- **The contact refuses** (automatically, section 2.5). Now: the texts read
  "Sent to relay", then "Not delivered", and the user must send them again
  (`chat.rs:651-678`). H1: "Not sent yet", then "Not delivered" (never left
  the phone). H2: they stay `Queued` and go on the next session; the user
  sees only a delay. `RUNTIME_VERIFIED` (last row of the table).
- **The contact never answers** (offline for good, deleted the contact, or
  the R-84 attacker's bundle, which the contact never confirms,
  `docs/SECURITY-FINDINGS.md:2821`). All three show "Waiting for X to
  accept the secure session." (`ChatScreen.kt:320`). Now the texts read
  "Sent to relay"; H1 "Not sent yet"; H2 `Queued`. `INFERRED` from the
  labels and the measured states.

### 4.4 What the hold does not close

- **A card with both keys replaced.** Whoever can get a wrong signing key
  pinned can replace the X25519 key too, answer the handshake, confirm the
  session, and read everything at once (R-84, "Why LOW",
  `docs/SECURITY-FINDINGS.md:2821`). The hold does nothing there: the
  session is confirmed.
- **A theft while the session is still held.** If the contact's identity
  secret is stolen while the device still holds such a session, or a
  quantum computer is at hand then (in R-84 the attacker's bundle supplies
  the PQ prekey, so the KEM secret is known anyway), the attacker can
  compute the session's keys, forge the contact's confirmation and receive
  the held texts. The hold protects only against a theft after the session
  was given up. `INFERRED`; the model run meant to check it did not finish
  (section 6), so it is `NOT_VERIFIED` by the tool.
- **Sessions made on the raw path**, if they stay unheld (section 4.1).
- **The dead end.** With the hold alone, 6 of the 10 seeds still fail (1179,
  2729, 3103, 12358, 12816, 14073) in both variants; 13682, 15134, 15762 and
  18857 pass, `INFERRED` by a changed course of events rather than a fix
  (`RUNTIME_VERIFIED` for the pass/fail results).

### 4.5 The hold with each dead-end option

All six combinations of the hold (H1, H2) with D1, D2 and D3 passed all ten
seeds (60 runs, `RUNTIME_VERIFIED`). Separately:

- **D1**: the notice is not a session message, so the hold does not delay
  it. With H2, A's queued texts survive Resolve and go on B's new session.
- **D2**: with H2 the parked session holds nothing but its OPEN, so "commits
  no new texts" is what H2 already does.
- **D3**: the hold lengthens the time to confirmation; the time bound must
  stay well above it.
- **D4**: not combined (it fails alone).
- **D5**: independent.
- **No hold**: D1, D2 and D3 each pass the ten seeds alone.

### 4.6 What can break

- The cost above, after every reset and every refusal, not only at the
  first contact (`INFERRED` from the table's reset row).
- Conflicts are still detected: the contact's first message is its OPEN,
  which the hold lets out. `RUNTIME_VERIFIED` only in the sense that the
  soak and the ten seeds raised and resolved conflicts with the hold on.
- H2 changes what `Queued` means (also "waiting for the contact to
  confirm") and the conflict banner's promise (`ChatScreen.kt:312-315`).
- A GONE of a held session waits like any other message
  (`docs/PQ-VERSION-FLOOR-DESIGN.md:288-292`).

## 5. Not doing the hold: R-84 accepted as a known limitation

R-84 needs all of: a wrong card pinned, the relay handing over the
attacker's bundle, and later a quantum computer or the contact's identity
secret; and it exposes only what the user sends before confirmation
(`docs/SECURITY-FINDINGS.md:2821`, "It needs all of", "Bounds"). Whoever
achieves the first need can instead replace both keys and read every session
at once ("Why LOW"). Against that attacker the hold removes the slower,
weaker route and leaves the stronger one. Its price is paid by every user
at every first contact and every reset (section 4.2). Accepting R-84 means:
no code, a tracker PR that records the Owner's decision (ACCEPTED means
"The Owner accepted the residual; the row names the decision",
`docs/SECURITY-FINDINGS.md:1026`; R-84's status says no such decision is
recorded, `:2821`), and the hold stays as written for the version overlap it was made for
(`docs/PQ-VERSION-FLOOR-DESIGN.md:280-313`). What would change the balance
(`INFERRED`): if the contact's X25519 key were one day checked by a route
that does not cover the signing key (a key directory, for example), that
check would catch the full replacement but not R-84's card, which keeps
the contact's X25519 key; R-84 would then be the main way left, and the hold
worth its price. A tie the other way, in which the X25519 key's holder
vouches for the signing key, would make R-84's card impossible and the hold
unnecessary for it; a signature by the signing key alone would not, since
an attacker can sign the contact's public X25519 key with their own.

## 6. ProVerif

- **The dead end (D1–D5).** The models do not cover the ratchet, refusals or
  the relay (`docs/pq-handshake-v2-proverif/README.md:228-231`), so D2,
  D3 and D5 need no model change: they change only which session a device
  keeps. D1 (and D4) add an authenticated notice that ends a session. A
  small new model of that notice is advisable with D1's code: B gives up a
  session made from handshake H only if A withdrew H, once per H.
  `INFERRED` that ProVerif settles this quickly: one MAC under a static DH.
- **The hold.** `s_fs.pv` and `s_hndl.pv` model an initiator that sends its
  data right after deriving the root key, before confirmation; their false
  results for the initiator's data are R-84
  (`docs/pq-handshake-v2-proverif/README.md:129-130`). Variants with the
  initiator's data moved after its confirmation event were run with
  ProVerif 2.05 (built from source, archive checksum matched) in the
  disposable copy: `s_fs_hold.pv` `RESULT not attacker_p1(secretI[]) is
  true.` and `RESULT not attacker_p1(secretR[]) is true.` (34 s);
  `s_hndl_hold.pv` true and true (36 s). `RUNTIME_VERIFIED` in the symbolic
  model. The existing models need no change, since the hold only delays an
  output; if the hold is coded, its PR should add these two variants and
  keep the originals as the record of the build without it. A further
  variant (`s_fs_hold_late.pv`: the initiator still waiting when the
  long-term secrets are published) was started to check section 4.4's
  second item and gave no result within an hour: `NOT_VERIFIED`.

## 7. Test plan

For every option, in the code PR:
- **The ten seeds** as regression runs: each of section 3.1's seeds, with
  its event list where there is one, must pass `soak_one`; the five with
  event lists also as fixed scenarios in `soak_quick` (`soak.rs:1472`), so
  the normal test run carries them.
- **A scripted test** of seed 2729's six events (reset A, reset B, round B,
  A holds, reset B, round A) with the two-phone harness, asserting both
  phones `Established` and a text each way delivered.
- **Mutation**: undo the fix's key line and see the scripted test and the
  seeds fail.
- **The long test**: 25 minutes on two threads before review, the 2.5-hour
  run (`soak.rs:70`) before the merge request. The four seeds that D-421
  found failing only because the test does not wait out the ten-minute
  refusal interval stay a separate, test-only question.

Per option, in addition:
- **D1**: crash at each new durable step (notice recorded, sent, B's
  reset); a notice that arrives before the handshake; a lost notice
  (resent); a replayed notice after B's reset (dropped); an older build
  that drops reason 6 (today's dead end, Reset works); a forged notice
  (dropped); the new model (section 6).
- **D2**: a delayed genuine session of B wins; B accepts S_A instead; a
  replayed old first message of B while A waits (documents the risk of
  section 3.4); texts committed before Resolve end delivered or "Not
  delivered", never lost.
- **D3**: a genuine session of B delayed just under the bound raises no new
  conflict; the bound survives an app restart.
- **D5**: the long test's calm check presses Reset on a phone stuck in
  `AwaitingPeerSession` and requires recovery; the banner text.
- **H1 and H2**: a never-confirmed session sends only its handshake and OPEN
  (count the envelopes on the relay); after confirmation the texts go in
  order (the envelope count exists for a held session below the own
  version, `tests/version_floor.rs:632`); the `sender away` and refusal
  cases of section 4.2 as tests; `tests/version_floor.rs:706` reversed and
  the other hold tests run under the one-version build; the raw path's
  chosen behaviour; mutation: remove the filter (`outbox.rs:184`) and see
  the envelope count test fail. H2 also: a refused session's texts are
  delivered on the next one; Resolve marks nothing not delivered.
- **No hold**: nothing to test; the tracker PR is checked against the code
  by a fresh agent (`repo-change-protocol` §9).

## 8. Order of work and review

Each fix is its own code PR, rung 4, with Arcium 2 required (each run
started only on the Owner's word), the dead-end fix first: the hold changes
the course of events in the long test (section 4.4, last item), which could
hide whether a dead-end fix works. The document corrections of section 3.3
go with the fix (or alone, under D5); the tracker changes (R-13's
preconditions, R-84's status) go in separate tracker PRs after the code they
describe (`repo-change-protocol` §9).

## 9. What this design does not establish

- That any prototype is correct: they skip durability, crashes, older
  builds and replays, and were run only on the ten seeds and, for the soak
  comparison, for 20 minutes each.
- The cause for the five seeds without a trace (section 3.1).
- That B's removal of the recorded handshake in 1179 does not change the
  outcome there (section 3.3).
- What the hold protects when a secret is stolen while a session is still
  held: the model run did not finish (sections 4.4, 6).
- Anything about real phones: the costs are rounds in a harness; the times
  are derived from the constants of section 2.6.
- That D2's replay risk is real or only theoretical: not tested.
- The relay's behaviour beyond `docs/NET-MESSAGING.md`.
- Any cryptographic property beyond the symbolic runs of section 6.

## 10. Questions for the Owner

**Answered by the Owner on 2026-12-17 in the Builder chat "Arcium 1.18":
Р93 а, Р94 в, Р95 а, Р96 а.** The questions are kept as they were asked.

**Р93 — How should the dead end be fixed?**
- **а) D1: Resolve also tells the contact, which then starts again
  (recommended).** Weak points: a new reason in the refusal format and new
  stored records (rung 4, Arcium 2); the contact's phone gives up its
  session because of the other user's Resolve, without its own user acting,
  and the texts it had sent show "Not delivered" (does that fit "only the
  user starts a reset"?); older builds ignore it; a relay can hold the
  notice back; a new message that can end a session needs its own model.
- б) D2: Resolve keeps the own session until one of the two wins. Weak
  points: a replayed old message can move a phone to a dead session with
  both phones showing "Established", a dead end with no banner; texts are
  no longer marked "Not delivered" at Resolve. No format change.
- в) D5: leave the program, correct the documents and show a hint to press
  Reset. Weak points: ordinary use (two resets, a delay, one Resolve)
  keeps reaching it; the user has to act on a hint; the long test keeps
  these seeds as known failures.
- Not offered: D3 (an automatic restart after a while) needs the Owner to
  reverse the decision of 2026-11-18; D4 failed in the experiment.

**Р94 — Should every new session be held until the contact confirms it?**
- а) Yes, H2: texts wait unencrypted in the queue. Weak points: the first
  text after every new session (first contact, every reset, every refusal)
  waits for the contact's answer: seconds when both apps are open, but when
  the sender closes the app first and background receive is off, it waits
  on the phone until the sender opens the app again; more code than H1; the
  conflict banner's text changes. Gain besides R-84: texts survive a
  refusal and a Resolve instead of showing "Not delivered".
- б) Yes, H1: switch on the hold already written. Weak points: the same
  wait; refused texts still show "Not delivered" and must be sent again.
- **в) No: accept R-84 as a known limitation, recorded in the tracker by a
  separate PR (recommended).** Weak points: texts sent before confirmation
  stay readable later by an attacker who got a wrong card pinned, controls
  the relay and later steals the contact's identity secret or has a quantum
  computer; if the contact's X25519 key is one day checked by a route
  that does not cover the signing key, the full replacement is caught, this
  argument goes, and the hold should come back.

**Р95 — If more than one change is chosen, in what order?**
- **а) The dead-end fix first, its own PR; the hold, if chosen, after, in
  another PR (recommended).** Weak points: two Arcium 2 reviews (two
  costs); the dead-end tests are run again on the second PR.
- б) Both in one PR. Weak points: one larger review; when a test fails, it
  is harder to tell which change broke it; against one concern per PR.
- в) The hold first. Weak points: the dead end stays longer; the hold
  changes the course of the long test (4 of 10 seeds passed without a fix),
  which can hide whether a later fix works.

**Р96 — What happens to the ProVerif models?**
- **а) Each code PR adds what it needs: the hold's PR the two hold variants
  (section 6), D1's PR a small model of its notice; D2, D3 and D5 none
  (recommended).** Weak points: the models still do not cover the ratchet
  or the session states where the dead end lives; the D1 model is new work.
- б) No model changes; results stay in PR texts. Weak points: the hold's
  claim and D1's new message are not checked by anything kept in the
  repository.
- в) A larger model with refusals and restarts. Weak points: much work, may
  not finish (earlier runs of large models timed out,
  `docs/pq-handshake-v2-proverif/README.md:60`), and delays the fix.
