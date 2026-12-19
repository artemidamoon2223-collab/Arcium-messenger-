# "Delete for everyone" and disappearing messages: design

**Status: design with the Owner's decisions taken; nothing here is
implemented.** It is the design the Owner asked for before the separate
update that follows version 3 (Owner decision Р74 б, continuity journal
D-359: "a separate update right after version 3, while the Owner is the
only user; each still needs its own design, reviews and the Owner's
word"). **Owner decisions (2026-12-15, journal D-398 and D-400): Р76 б,
Р77 а, Р78 а, Р79 а, Р80 в, Р81 б, Р82 а, Р83 а, Р84 а, Р85 б** (section
13; the text below follows them, and the options not taken are kept only
in section 13 and where a reason is recorded). The code is a separate
task on the Owner's word.
The question numbers start at Р76 because Р75 is already taken (the removal
of the version-2 entry points, `docs/PQ-REKEY-V3-DESIGN.md:18`).

When coded this is **rung 4**: new payload types inside the ratchet
plaintext (PROTOCOL), new and changed store record formats
(DURABLE_STATE), the network layer (NETWORK), the UniFFI surface and the
Android screens (FFI, ANDROID_LIFECYCLE). Both phones must run the new
build before either feature is used (section 9). No cryptographic
primitive, key derivation, ratchet rule or control prefix changes: every
new message is an ordinary ratchet message with a new `PAYLOAD_V2` type.

Written against `main` `03cf5905b83ed54f0f4d6ea4975a28ade174d194`; every
`path:line` below was read at that commit. Labels: `SOURCE_VERIFIED` (read
in the source at that commit), `INFERRED` (reasoned, not observed),
`NOT_VERIFIED` (not checked, with the reason). The crypto chat's analysis
of 2026-12-08 (artifact `9C8n5VFga8PsP3fjEf4Sct`, read for this draft as
information; written against `6fd7e5c`, before version 3 took payload
type 9) proposed the same overall shape (one delete message naming message
ids; a timer carried in the message); its facts were re-checked here and
its type numbers are not reused.

---

## 0. In one paragraph

A sender who deletes a message for everyone wipes its own copy and sends,
inside the existing session, a small DELETE message that names the
message by the 32-byte message id both phones already derive from its
ciphertext. The receiving app wipes its copy only if that id is a message
it received from the same contact, and remembers ids that have not arrived
yet so that a late copy is never shown. A disappearing message carries its
timer inside the encrypted text; each phone wipes its own copy when its
own clock says the timer has run; no message announces a setting, as
each side's timer applies to its own texts (Р79 а). All of it rests on the other phone running
an unmodified app: the design can make an honest app forget, it cannot
make a dishonest one forget, and it cannot undo what was already read.

## 1. Goals and non-goals

Goals:

- **G1.** The user can remove a text they sent from their own phone and
  ask the contact's app to remove it too.
- **G2.** The user can set, per conversation, a timer for their own
  texts, so that each such text is removed from both phones a set time
  after it was sent (sender) and read (receiver: when the chat is marked
  seen, at the latest 7 days after the receiving phone recorded it;
  Р80 в).
- **G3.** Only the sender of a text can cause its removal on the other
  phone. Neither the relay nor anyone else can.
- **G4.** Removal survives a crash at any point (S2-B2 style: each step
  one transaction, every step repeatable).
- **G5.** The relay learns nothing about which message is deleted or that
  a timer is set. It does see more envelopes: each deletion request (and
  each replaced one, section 5.7) and each receipt for them, in sizes that
  grow with the number of ids pending.
- **G6.** The app tells the user exactly what was and was not promised
  (section 2).

Non-goals:

- Proof that the other phone deleted anything. There is none, and the UI
  must not suggest one.
- Removing an envelope from the relay. The relay keeps an undelivered
  envelope until the recipient deletes it or it is 7 days old
  (`docs/NET-MESSAGING.md:410-412`; default TTL
  `crates/relay/src/server.rs:129`); it is ciphertext only. A relay command
  "remove my undelivered envelope" would change the relay protocol and
  tell the relay that the sender changed their mind; not proposed.
- Deleting the contact's messages on the contact's phone. Only one's own
  messages can be deleted for everyone.
- Report or evidence features. The crypto chat's analysis notes that a
  deleted or expired message can no longer be attached to a report; this
  design keeps nothing "just in case" (that would make the promise false).
- Anonymity towards the relay (`docs/NET-MESSAGING.md` section 8): not
  changed, not improved.
- **Not the same "delete for everyone" as in tracker R-9.** In
  `docs/SECURITY-FINDINGS.md:1994-1996` and `:2002-2003` the phrase means
  a relay-mailbox rule (delete a message with no session whatever its
  sender, so that keeping or deleting it does not show whom the owner
  pinned). That rule is unrelated to this feature and is not designed
  here. The name collision should be fixed in the tracker when this
  design is accepted (a tracker PR, `repo-change-protocol` §9).

## 2. What deletion can and cannot promise

The honest sentence for the UI, delete for everyone: "Deleted on this
phone. Their app will delete it when it receives your request. If they
already read, copied or photographed it, that cannot be undone."
For disappearing messages: "Both apps delete the messages you send in
this chat after the time you set. This protects the chat if a phone later falls into
other hands. It does not stop the other person from keeping a copy before
then."

| threat or situation | what this design does | what it cannot do |
|---|---|---|
| contact with an unmodified app | wipes the text in its history and inbox | undo a reading, a screenshot (the app sets `FLAG_SECURE`, `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:26`, `SOURCE_VERIFIED`, which stops system screenshots, not a second camera) |
| contact with modified software | nothing: the request is a request | force or verify deletion |
| contact's phone offline | the request waits in the sender's outbox and is retransmitted until the contact's receipt, or given up after 8 days (Р84 а; section 5.5) | delete earlier than the contact's next sync; reach a phone offline for longer than 8 days |
| the relay | sees more small envelopes (section 5.7); it cannot forge, replay into effect, or read a DELETE; a dropped one is retransmitted until the give-up | stop the relay from **defeating a delete by withholding**: a relay that holds the text back and drops every DELETE until the sender gives up (8 days, Р84 а) can then release the text, and it is shown; the sender sees "deletion not confirmed", and its other short texts to that contact stay undelivered for those days, as the relay cannot tell a DELETE from a short text (5.7). A relay that delivers the DELETE but holds the text can release it once the receiver's marker for it is gone (dropped by the cap, section 6.3). Either way the ratchet still decrypts the late text: a skipped message key stays usable until it is used or evicted from the full store of 2,000 (`crates/core-crypto/src/ratchet/checkpoint.rs:123`; `docs/NET-MESSAGING.md:739`); no clock limits it (`INFERRED`). Also: delay the DELETE until after the receiver's 8-day window (Р76 б), which then ignores it |
| notifications | the message notification never carries a sender or text ("New message", "Open the app to read it.", secret on the lock screen: `android/app/src/main/kotlin/com/arcium/messenger/messaging/BackgroundReceiveService.kt:203-215`, `SOURCE_VERIFIED`), so there is no text to retract | remove what another app (a notification logger with the user's permission) recorded: there is no text in it to record |
| backups | the app has no backup: `allowBackup="false"` and every domain excluded from cloud backup and device transfer (`android/app/src/main/AndroidManifest.xml:18-19`, `android/app/src/main/res/xml/data_extraction_rules.xml`, `SOURCE_VERIFIED`) | anything outside the app (a photo of the screen, a rooted device's own backup) |
| forensic recovery from flash | rows are deleted with SQLite `secure_delete` on (`crates/core-storage/src/lib.rs:125`, `SOURCE_VERIFIED`) and the history's text is removed (section 8) | guarantee erasure: the rollback journal (`journal_mode = DELETE`, `crates/core-storage/src/lib.rs:116`) is unlinked, not overwritten, so earlier encrypted pages may remain on flash (`docs/NET-MESSAGING.md:1509-1512`); flash wear levelling keeps old blocks; whether `secure_delete` overwrites the old cell on an UPDATE is not shown (only DELETE is tested, `crates/core-storage/src/lib.rs:989`). All of it is encrypted under the store's master key; an attacker who can read the app's private files is outside the v1 threat model (`docs/S2-B2-DURABLE-MESSAGING.md:651-661`) |
| process memory | the Rust copy of a text is in `Zeroizing` buffers | the text also lives in Kotlin `String`s (`PlaintextText`, `android/app/src/main/kotlin/com/arcium/messenger/ffi/Plaintext.kt:3-14`: "nothing here wipes"), in the screen's state until it reloads, and wipes do not run on `abort`/`SIGKILL` (tracker H-8, `docs/SECURITY-FINDINGS.md:247`; stack copies H-7, `:246`) |
| ids left behind | the message id stays (`seen:` record, history index, tombstone) to keep a late copy from being shown | hide that a message existed and when; the ids are hashes of ciphertext and say nothing of the text |

Disappearing messages protect mainly against someone who later gets the
unlocked phone and opens the app. That is close to the edge of the v1
threat model, which excludes an attacker with access to the app's private
files (`docs/S2-B2-DURABLE-MESSAGING.md:651-661`). The UI text should
claim no more than "removed from the chat", never "erased from the
phone". `INFERRED`.

## 3. Facts the design rests on

| fact | where | label |
|---|---|---|
| Payload types in use: 5 TEXT, 6 RECEIPT, 7 OPEN, 8 GONE, 9 REKEY; RECEIPT and GONE carry `count(2)` then 1–256 ids of 32 bytes | `crates/mobile-ffi/src/network/wire.rs:76-80`, `:89`, `:417-429`; `docs/NET-MESSAGING.md:693-699` | `SOURCE_VERIFIED` |
| A first byte 1–4 is read as `PAYLOAD_V1`, so those type numbers cannot be reused; 0, 17 and 18 are the control prefix's types | `wire.rs:372-374`; `docs/NET-MESSAGING.md:690-691` | `SOURCE_VERIFIED` |
| `PAYLOAD_V2` = `type(1) len(2) content zeros`; a receiver refuses a `len` past the end or a non-zero fill; unknown types decode to `None` | `wire.rs:330-365`, `:371-391` | `SOURCE_VERIFIED` |
| Envelope sizes 256 … 32768; overhead 118 bytes besides the payload; largest content 32,647 bytes; the history accepts texts up to 16 KiB | `wire.rs:94`, `:105-115`; `crates/mobile-ffi/src/network/chat.rs:39` | `SOURCE_VERIFIED` |
| An unknown payload is discarded, reported, acknowledged locally (its `seen:` record written) and never receipted | `crates/mobile-ffi/src/network/inbox.rs:526-532` | `SOURCE_VERIFIED` |
| A duplicate is answered again only if a receipt was committed for it when it was first accepted | `inbox.rs:174-176`, `:590-598` | `SOURCE_VERIFIED` |
| GONE abandons only pending texts (`t`) and rekey carriers (`q`) named in it | `inbox.rs:503-524` (filter `:511`) | `SOURCE_VERIFIED` |
| Message id = `SHA-256("ARCIUM-MESSAGE-ID-V1" ‖ wire)`; both peers derive it, it is never transmitted; a retransmission is the same bytes and so the same id | `crates/core-protocol/src/messaging.rs:36-52`; `docs/NET-MESSAGING.md:546-548` | `SOURCE_VERIFIED` |
| Client ids in use start with `t`, `r`, `o`, `g`, `q`; `is_reserved` makes the raw `send_message` refuse them | `wire.rs:433-466` | `SOURCE_VERIFIED` |
| A history entry holds `outgoing, state, at_ms, app_id, message_id, text` (`ENTRY_VERSION` 1); an outgoing entry gets its message id when committed; an incoming one is indexed by `chat-i:v1/<peer>/<message id>` | `chat.rs:44`, `:413-437`, `:392-394`, `:1801-1834`, `:1905` | `SOURCE_VERIFIED` |
| Entry seqs are contiguous and "no entry is ever deleted": pages are read by key, without listing | `chat.rs:292-294` | `SOURCE_VERIFIED` |
| Seen is per conversation (`seen_seq = last_seq`), not per message | `chat.rs:1043-1047` | `SOURCE_VERIFIED` |
| A received text sits in the durable inbox record (with its plaintext) until the history records it and marks it read; acknowledging deletes the record and writes `seen:` | `crates/core-protocol/src/messaging/records.rs:182-194`, `:55-57`; `chat.rs:1866-1872` | `SOURCE_VERIFIED` |
| `cancel_text` gives up a pending text; a copy the relay already holds may still arrive | `chat.rs:1049-1121` | `SOURCE_VERIFIED` |
| An entry's `at_ms` is the time it was queued (outgoing) or the time the history recorded it (incoming) | `chat.rs:1007`, `:1825` | `SOURCE_VERIFIED` |
| `conversation` counts every incoming entry after `seen_seq` as unread and previews the newest entry | `chat.rs:873-878` | `SOURCE_VERIFIED` |
| `chat_entries` and `chat_entries_page` run `refresh`, which writes (records texts, marks them read) | `chat.rs:900`, `:923`, `:1866-1872` | `SOURCE_VERIFIED` |
| The store writes a value with `INSERT … ON CONFLICT DO UPDATE` (an overwrite is an UPDATE) | `crates/core-storage/src/lib.rs:462-466` | `SOURCE_VERIFIED` |
| `delete_contact` deletes a fixed list of per-contact records and the history namespaces | `chat.rs:1254-1276` | `SOURCE_VERIFIED` |
| Every store namespace must be named in the switch's table; a test fails otherwise | `crates/mobile-ffi/src/switch.rs:28-29`, `:109-171` | `SOURCE_VERIFIED` (the test itself not re-run) |
| The Android app keeps no message database of its own: the screen reads `chat_entries_page` and holds the entries in memory | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:128-166`; the list of `android/app/src/main/kotlin` files | `SOURCE_VERIFIED` |
| Clocks: every time rule in the network layer reads this device's wall clock; the signed-prekey, rekey and switch rules count a distance "in either direction", the far-skip waits do not | `crates/mobile-ffi/src/network.rs:1006-1033`; `docs/NET-MESSAGING.md:1522-1541`; `docs/PQ-REKEY-V3-DESIGN.md:722-741` | `SOURCE_VERIFIED` |
| The chat screen's `ViewModel` reloads on every change and calls `mark_seen` while the app is visible; it stays alive while Settings is opened on top of the chat | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:149`, `:160-163`; `ui/navigation/AppNavigation.kt:70`, `:73-75` | `SOURCE_VERIFIED` for the calls; that the `ViewModel` stays alive under Settings is the navigation back stack's behaviour, `INFERRED`; not run |

## 4. Identifying a message

A stable id exists today: the 32-byte message id. The sender knows it for
each committed text (stored in the entry once committed, `chat.rs:1905`);
the receiver knows it for each accepted text (the `chat-i` index,
`chat.rs:1812-1830`). It is the id receipts and GONE already use, so no new
identifier is needed (`SOURCE_VERIFIED` as above).

Properties that matter here (`INFERRED` from the derivation):

- It names one ciphertext. A text sent again by the user after
  `NotDelivered` is a new message with a new id: deleting one copy does not
  delete the other. The sender's UI deletes per entry, so this matches.
- The `chat-i` index is per contact, not per session, and the version-3
  switch kept it (`switch.rs:125`). A DELETE sent on a later session can
  still name a text of an earlier one.
- The relay can compute the id of any envelope it stores (the input is
  the envelope after its clear header). The id is inside the DELETE's
  ciphertext, so the relay cannot tell which message a DELETE names unless
  it breaks the encryption.
- A `Queued` entry is recorded with no message id (`chat.rs:1004-1010`).
  Usually it never left the phone, but not always: a crash after the
  commit and before the entry advanced leaves it `Queued` with a committed
  message (`chat.rs:1908-1913`). The sender therefore checks the send
  record (`prior_send`, as `cancel_text` does, `chat.rs:1077`) and
  treats a committed one like `Pending` (section 6.1).

The application's id (`app_id`) is not transmitted and is not used on the
wire.

## 5. Wire format

### 5.1 New payload types

| type | name | content | answered with a receipt |
|---|---|---|---|
| 10 | DELETE | `count(2)` then 1–256 message ids of 32 bytes (the RECEIPT/GONE encoding, `wire.rs:405-429`) | yes |
| 11 | TIMED_TEXT | `timer_secs(4, big-endian, ≥ 1)` then the text bytes | yes (as TEXT) |

No message announces a timer setting (Р79 а). A TIMER type for a shared
setting belonged to option Р79 в, which was not taken; type 12 is not
assigned and stays unknown.

`timer_secs` is a duration, not a time: no clock reading crosses the wire,
so the two phones' clocks are never compared (section 7.3). TEXT (type 5)
stays "no timer". The values offered in the UI are a list in the app (for
example off, 5 minutes, 1 hour, 1 day, 1 week, 4 weeks); the wire carries
any value from 1 to 2^32−1 seconds, so the list can change without a wire
change. A receiver applies the value as given, also one its own list
does not offer: it is a duration the sender chose for its own text.

Decoding follows the existing rules: a `len` past the end, a non-zero
fill, a DELETE with 0 or more than 256 ids or a length that is not
`2 + 32·count`, or a TIMED_TEXT shorter than 4 bytes or with timer 0, is
`None` (unknown payload).

### 5.2 Sizes

The payload header is 3 bytes and every message costs 118 bytes besides
its payload (`wire.rs:105-115`). `INFERRED` arithmetic from those:

- DELETE naming up to 4 ids: `118 + 3 + 2 + 128 = 251` bytes, the
  256-byte size, the same as a receipt or GONE with as many ids
  (`docs/NET-MESSAGING.md:540-542`); 5–12 ids 512 bytes; 256 ids 8,315
  bytes, the 16,384-byte size. Since a DELETE names every id still pending
  (5.5), its size grows with the number of unanswered deletions.
- TIMED_TEXT: 4 bytes more than a text of the same length, so a text of
  132–135 bytes moves from the 256-byte size to 512 (and likewise at each
  size's edge). The largest text the history accepts (16 KiB) still fits
  the largest size with room to spare (`chat.rs:39` against
  `wire.rs:110`).

### 5.3 Client ids in the outbox

Send-id records are kept per contact and forever, and a repeated `send`
with an id that already has one returns the earlier outcome (also
`Abandoned`) and encrypts nothing (`crates/core-protocol/src/messaging.rs:623-626`;
`prior_send`, `:802-812`). So every message that may have to be committed
again needs a fresh id each time:

- DELETE: `d ‖ sha256(ids) ‖ round(8)`, where `round` is the minute of the
  commit (as GONE's re-commit, `wire.rs:486-500`). A first commit and every
  re-commit (after GONE, a reset, or a replaced set) get distinct ids.
- TIMED_TEXT: the text id space, `t ‖ app_id`, so everything the network
  layer does for a text (refresh, cancel, GONE, receipts, history states)
  applies unchanged.

`is_reserved` (`wire.rs:456-462`) gains `d`. The raw `send_message` then
refuses ids starting with that byte; it is called only by
instrumentation tests and a debug provider
(`docs/NET-MESSAGING.md:531-535`). `INFERRED`: no stored raw id starting
with `d` is known; not checked on the Owner's phones.

### 5.4 Authentication: only the sender can delete

A DELETE is a ratchet message of the session with contact P, so
only a holder of that session's keys can produce one (the type byte is
inside the AEAD, as for every payload; `docs/NET-MESSAGING.md:704-707`).
The rule that makes "only the original sender" true is on the receiver:

> **Rule D1.** A DELETE that arrived in P's session acts only on ids found
> (a) in P's incoming index `chat-i:v1/<P>/<id>` pointing at an incoming
> entry, or (b) as a pending inbox record of P whose payload decodes as
> TEXT or TIMED_TEXT (never OPEN, RECEIPT, GONE, REKEY or another DELETE:
> those are the network layer's, and deleting them would skip their
> effect), or (c) as a marker for P (section 6.3). It never looks at
> outgoing entries, at another contact's records, or at any other
> namespace.

Consequences (`INFERRED` from the rule and the record layout):

- P knows the ids of the receiver's own messages (both sides derive them),
  but those are outgoing entries here, which D1 never consults: P cannot
  delete what the receiver wrote.
- Another contact Q cannot name P's messages: Q's DELETE is checked
  against Q's records only.
- The relay cannot make a DELETE (no session keys). A replayed DELETE
  envelope is a duplicate: the ratchet refuses a consumed position, the
  inbox recognises the id, and a DELETE is idempotent anyway.
- P with modified software can delete any of its own messages at any
  time within the receiver's 8-day window (Р76 б), and, through (b) and (c), any
  text of its own the receiver has not yet recorded, whatever its age:
  such a text has no receive time to check a window against.
- P can create "deleted" lines in the receiver's chat at will (a DELETE
  naming random ids, then never sending the texts, leaves only markers;
  but one naming a text in the inbox makes a tombstone line). Only P's own
  texts are affected, so this is noise, not forgery.

### 5.5 Receipts, outbox, GONE, resets

- A DELETE or TIMED_TEXT is answered with a receipt, like a text
  (`inbox.rs:465`), and leaves the sender's outbox on that receipt. A
  duplicate is answered again under the existing rule (`inbox.rs:590-598`),
  since a receipt was committed for it.
- **A receipt means the receiver's app committed the request, not that it
  acted on it.** An out-of-window DELETE (Р76 б) is receipted and ignored;
  so is one naming an id the receiver never had. The sender's UI says
  "their app received the request" and nothing more.
- The receiver applies a DELETE **before** it commits the
  receipt, so a receipt never precedes the effect (order in 6.2).
- **The pending-deletion set.** The sender keeps the ids it asked to
  delete and has no answer for in a per-contact record `chat-d` (8.1):
  for each id, the time it was added (this device's clock); and the client
  id and message id of the one DELETE message now pending, with the ids it
  names. Committing a new deletion abandons the pending DELETE message and
  commits one naming the whole set (up to 256; more wait for the next), in
  the order: write the new set to `chat-d`, abandon the old message, commit
  the new one and record its ids in `chat-d`. As for the rekey carrier
  (`docs/NET-MESSAGING.md:819-823`), a contact that never answers cannot
  fill the outbox.
- **On a receipt.** `settle` calls `acknowledge_outgoing` as today
  (`inbox.rs:485-496`); then, if the acknowledged id is the pending DELETE
  recorded in `chat-d`, exactly the ids that DELETE named are removed from
  the set (the ids added after it stay, and a later DELETE names them). A
  crash between the two leaves the set unchanged; each round reconciles
  `chat-d` with the send record of the recorded client id (`prior_send`):
  acknowledged removes its ids, abandoned clears the pending message so a
  new one is committed. No new `core-protocol` entry point is needed.
- **GONE must abandon DELETE messages too.** Today GONE
  abandons only `t` and `q` ids (`inbox.rs:511`); a DELETE the contact can
  never decrypt would be sent forever. After GONE the ids stay in the set.
- **A reset or a restart by the contact** gives up the session's pending
  messages. The set is not a session record and survives.
- **Re-commits are rate-limited.** After GONE, a reset or a reconciliation
  that found the pending DELETE abandoned, a new DELETE for the same
  contact is committed at most once an hour. Without a limit, a
  contact whose session repeatedly names it GONE would drive an automatic
  loop, each turn adding a permanent `sendid:` record. The give-up below
  bounds the total: at most about 24 × (give-up days) re-commits per id.
- **Give-up by time (a new kind of rule).** Every existing outbox give-up
  is by an event (a receipt, GONE, a reset, a cancel). This one is by
  time: an id in the set whose added time is, in either direction of this
  device's clock, more than the give-up period from now is dropped from
  the set, and the entry shows "deletion not confirmed" (Р84 а). The
  period is the receiver's window of Р76 б, 8 days: a DELETE arriving
  later would be ignored anyway. When ids are dropped, the pending DELETE
  message is abandoned if it names only dropped ids, or abandoned and
  replaced by one naming the rest (under the rate limit). Otherwise an old
  build, which never answers, would keep it in the outbox for ever.

### 5.6 Replay and reordering

| case | outcome |
|---|---|
| DELETE arrives before the text (ratchet skipped keys, retransmission order, relay order) | a marker is written (6.3); when the text arrives it is accepted by the ratchet and receipted as usual, and the history writes a tombstone instead of the text |
| DELETE and the text in the same round | the text is still an inbox record when the DELETE settles: D1 (b) applies (6.2) |
| DELETE after the text was shown | the entry's text is removed (section 8.2) |
| DELETE named twice, a duplicate DELETE, or a replaced (superseded) DELETE arriving after its successor | no effect the second time; each is receipted |
| DELETE for an id never sent | a marker that is never used, dropped by the cap (6.3) |
| TIMED_TEXTs with different timers, in any order | each keeps the timer it carries; no text changes this device's own setting (Р79 а) |

### 5.7 What the relay sees

A DELETE with up to 4 ids is a 256-byte envelope, the size of
a receipt, OPEN, a small GONE or a short text. Unlike a receipt it is not
sent in the round a message arrived, so by timing it looks like a short
text. More than that, `INFERRED` from 5.2 and 5.5, not measured:

- each new deletion while one is pending sends a new DELETE naming the
  whole set, so its size grows with the number of unanswered ids, and a
  run of deletions shows as a run of envelopes of growing size;
- a replaced DELETE the relay already accepted stays in the contact's
  mailbox until fetched or 7 days old, and takes a place among the 4,096 a
  mailbox holds (`docs/NET-MESSAGING.md:413-415`);
- every DELETE, replaced or not, draws a receipt back.

A TIMED_TEXT is a text 4 bytes longer. Which message is deleted, and that
a timer is set, is not visible.

## 6. Delete for everyone

### 6.1 On the sender

"Delete for everyone" is offered for an outgoing entry only within 24
hours after the text was sent: from its commit, recorded in the entry's
version-2 field `started_ms` (8.1), or, for an entry written before this
update, from its `at_ms`, the time it was queued (`chat.rs:1007`);
counted by the clock rule of 7.3 (Owner's decision Р76 б); later the entry can only be deleted from this phone
("delete for me", below). The receiver enforces its own, wider window
(6.2), so the 24 hours are a promise of an unmodified app, not a limit a
modified one cannot pass.

For each outgoing entry the user deletes, **the text is wiped first**:

1. In one chat transaction the entry becomes a tombstone (text removed,
   state Deleted) and leaves `OpenSeqs`; if it has a message id, or its
   send record says it was committed (section 4), the id is
   added to `chat-d`. Deleted, Expired and ExpiredUnseen are **final states**:
   `advance_in` (`chat.rs:577-612`, which today allows `Cancelled →
   Delivered`, `:587-593`) must refuse every transition out of them, and
   `is_open` (`chat.rs:371-377`, which lists only the three open states)
   already returns false for them, so `advance_in` drops them from
   `OpenSeqs`.
2. If a committed message is still in the outbox, it is abandoned (as
   `cancel_text` abandons, `chat.rs:1105-1108`), and `publish_pending`'s
   check (`cancelled_text`, since renamed `given_up_text`, `chat.rs:1787-1797`; called at
   `outbox.rs:179`) treats Deleted like Cancelled, so a crash between 1
   and 2 never sends it. A copy the relay already holds may still arrive;
   the DELETE covers it.
3. A `Queued` entry with no committed message: step 1 only, no DELETE.

`cancel_text` itself is not called: it would move the entry to Cancelled
and could later move it to Delivered.

The sender's chat shows the same line as the receiver's, "This message
was deleted" (Р77 а); once the DELETE's receipt arrives the entry may add
"their app received the request" (5.5), and after the give-up "deletion
not confirmed" (Р84 а). It must not say "deleted on their phone".

Deleting a message, incoming or outgoing, from one's own phone only
("delete for me") is the same tombstone write without any message; an
outgoing one still in the outbox is abandoned as in step 2, with no
DELETE. It can ship with this work and needs no protocol change.

### 6.2 On the receiver

`acknowledge_incoming` opens its own store transaction
(`crates/core-protocol/src/messaging.rs:872-900`), so a DELETE cannot be
applied in one transaction with the chat records. The order, each step
repeatable:

1. **One chat transaction** for the whole DELETE: for each id, D1 (a)
   turns the entry into a tombstone; D1 (b) appends a tombstone entry and
   writes the `chat-i` index for that id (so the text is never recorded:
   `record_incoming` skips an indexed id, `chat.rs:1812-1815`); D1 (c)
   writes a marker. An id of D1 (a) whose entry was recorded more than
   8 days ago, by the clock rule of 7.3, is skipped (the window of
   Р76 б: 24 hours plus 7 days for a phone offline that long).
2. For each id of D1 (b): `acknowledge_incoming` of the text's inbox
   record (its plaintext deleted, `seen:` written). A crash before it
   leaves the text listed by `pending_texts`; `refresh` then finds the
   index, skips recording it and marks it read (`chat.rs:1866-1872`), which
   acknowledges it.
3. The receipt for the DELETE.
4. `acknowledge_incoming` of the DELETE itself.

A crash anywhere repeats `settle` (`inbox.rs:452-453`), whose step 1 is a
no-op for ids already handled. A single transaction would need a new
`core-protocol` entry point that takes the chat writes as side writes; not
proposed.

### 6.3 Markers for messages not yet here

`chat-x:v1/<P>/<id>`, holding the time it was written. `record_incoming`
(`chat.rs:1801-1834`) checks it: if present, it writes a tombstone entry
instead of the text, deletes the marker, and the text is marked read as
today. Markers are capped at 1,024 per contact, the oldest dropped first
(a per-contact list record makes the cap cheap, like `OpenSeqs`,
`chat.rs:318-367`), and have **no time expiry**: only P can create them,
so the cap bounds the store. A marker helps only when the DELETE reached
the receiver: a relay that withholds both the text and every DELETE until
the sender gives up defeats the delete after a fixed 8 days (section 2);
one that delivers the DELETE and withholds the text must outlast 1,024
later markers from P. Without a cap, 256 random ids per DELETE would grow
the store without bound.
`INFERRED` limit, the Owner may change it.

Residue: a text that arrives after its marker passes through the inbox
record (its plaintext in the store for one round) before the history
drops it.

### 6.4 Crash table (receiver)

| crash after | stored state | next |
|---|---|---|
| DELETE accepted (inbox record), nothing applied | DELETE in the inbox | the round settles it again |
| step 1 committed | tombstones, indexes, markers | `settle` repeats: step 1 is a no-op, steps 2–4 run |
| step 2 partly done | some texts still in the inbox, indexed | `settle` or `refresh` acknowledges them |
| receipt committed, DELETE not acknowledged | as above plus receipt | `settle` repeats: the receipt exists, the record is acknowledged |
| marker written, then the text accepted, crash before history | text in the inbox, marker present | `refresh` records a tombstone and marks it read |

Sender: the tombstone and the `chat-d` entry are one transaction; the
DELETE message is committed later by the round from the set, so a crash
between them only delays it. `INFERRED` from the S2-B2 transaction rules
(`docs/S2-B2-DURABLE-MESSAGING.md:66-103`).

## 7. Disappearing messages

### 7.1 What carries the timer (Р79)

Owner's decision Р79 а: each timed text carries its own timer
(TIMED_TEXT), and the conversation's setting is **local and applies to
one's own texts only**. The receiver deletes each text by the timer in that text. The app
may show "they use a 1-day timer" from the last timed text received; no
message announces it.

Why not (в), each text plus a TIMER message as in other messengers: with
a shared setting the contact's TIMER changes how long *your* future texts
live on *your* phone, and a shared counter can be pinned by a contact
(review of this draft: a counter at its maximum fixes the setting for
good) unless it is bounded. (а) has neither problem and needs no TIMER
type. Its weak point: the two directions may use different timers, and a
change reaches the contact only with the next text.

### 7.2 When the timer starts (Р80)

- **Sender:** when the text is committed (leaves `Queued`), not when it is
  queued, so a text can never expire before it was encrypted; and not on
  the receipt, so an undelivered text does not stay forever. If the
  sender's copy expires while the message is still in the outbox, the
  entry becomes a tombstone and the ciphertext is still delivered; the
  receiver then applies its own timer. The message stays in the outbox
  until its receipt, GONE, a reset or the give-up period of 5.5 (8 days
  after its commit, by rule б of 7.3), whichever comes first, and is then
  abandoned by the check `publish_pending` already makes for each pending
  text (`given_up_text`, formerly `cancelled_text`, `crates/mobile-ffi/src/network/outbox.rs:179`),
  as an Expired entry is in neither `chat-dl` nor `OpenSeqs`; a copy the
  relay already holds may still arrive.
  Without that bound, a text sent to an old build would be retransmitted
  for ever, as the hidden, final entry can no longer be cancelled.
- **Receiver** (Owner's decision Р80 в): when the conversation is marked seen,
  and in any case no later than 7 days after the history recorded the
  text (its `at_ms`, `chat.rs:1825`). How: a timed incoming entry is
  listed in `chat-dl` (7.5), not started, from the moment it is recorded;
  `mark_seen` starts every listed entry up to the new `seen_seq` (start =
  the time of the call, written to the entry); an entry recorded 7 days
  or more ago by rule б of 7.3 (Р81 б) counts as started at `at_ms` +
  7 days, a value reads compute the same way as the purge, which writes
  it; a started entry expires when its timer has run by the same rule. Without the listing, the texts of a chat that is
  never opened would never expire.
- `mark_seen` is per conversation (`seen_seq = last_seq`,
  `chat.rs:1043-1047`), so opening the chat starts every text in it, also
  those not scrolled to. Today the app calls it on every reload while the
  app is visible, not only while the chat screen is shown: the chat's
  `ViewModel` stays alive under the Settings screen and reloads on every
  change (section 3), so texts arriving then would start unseen
  (`INFERRED`, not run). The code PR calls it only while the chat screen
  itself is shown, an Android lifecycle change (section 9).

The two copies therefore disappear at different times: the receiver's
later by the delivery delay and the reading delay. That is inherent and
the UI should not suggest one moment for both.

### 7.3 Whose clock (Р81)

Each phone uses only its own clock for its own copy: the start time and
the deadline are local records, never sent. Clock skew between the two
phones therefore does not matter (`INFERRED`). What matters is a step of
this phone's clock. With start S, timer T, and one step back of B taken t
after the start (`INFERRED` arithmetic, as in
`docs/PQ-REKEY-V3-DESIGN.md:728-733`):

- (а) plain deadline, delete when now ≥ S + T: the copy lives T + B, with
  no bound; a step forward deletes early.
- (б) **distance in either direction**, delete when |now − S| ≥ T (the
  rule the signed prekey's rotation, the rekey and the switch's wait use,
  `network.rs:1016-1024`; `docs/NET-MESSAGING.md:1522-1541`): it deletes at
  once only if B ≥ t + T; otherwise it deletes when B + T has passed since
  the start. Since then B < t + T ≤ 2T, one step makes a copy live less
  than 3T. A step forward deletes early. A frozen clock stops expiry, as
  it stops every other time rule.
- (в) highest reading ever seen: a step back changes nothing, but one
  wrong reading in the future deletes every timed text at once and stays.
- (г) elapsed time since boot within one boot, the wall clock (rule б)
  across a reboot: store, per timed entry, the boot's elapsed reading at
  the start (Android `SystemClock.elapsedRealtime`, which counts deep
  sleep) and a boot identifier; while the boot is the same, a clock step
  changes nothing. Weak point: the boot clock must come from the platform
  (Rust's `Instant` is not specified to count sleep), a boot identifier is
  needed, and across a reboot the wall clock's weakness returns. More code
  for a gain only against steps within one boot.

Owner's decision Р81 б, for consistency with the signed-prekey, rekey
and switch rules (the far-skip waits are plain deadlines,
`network.rs:1006-1009`).
The phone's owner can always keep a text longer (a screenshot, a modified
app); the clock rule protects against accident and against a later holder
of the phone, not against its owner.

### 7.4 The setting

The setting is a per-contact local record, `chat-t` (8.1): `timer_secs`,
0 meaning off. Changing it changes only the timer that this device's
later texts to that contact carry: no message is sent, and nothing a
contact sends changes it (Р79 а). Texts already sent keep their own timer
(Owner's decision Р82 а). A retroactive change would let either side
shorten the life of the other's past messages, which is "delete for
everyone" in disguise and outside its rules.

### 7.5 Purging

- **The expiry filter does not write.** `chat_entries_page`,
  `chat_entries`, `conversation` and `conversations` never return the
  text of an expired entry: they apply 7.2 and 7.3 while reading. The
  filter adds no write; the `refresh` that `chat_entries` and
  `chat_entries_page` already run keeps its own writes (section 3).
- **Unread count and preview.** `conversation`'s unread count and preview
  (section 3) skip hidden entries. An incoming text that expired before
  it was seen is not hidden (Р85 б): it shows its line, which the
  preview shows and the unread count counts, as for a Deleted line. One
  that expired after it was seen is hidden and was already counted as
  read.
- **The purge writes** (tombstones, the inbox record of the same id if
  still pending, the starts of 7.2) at the start of each
  `sync_conversations` round, when a conversation is opened, and on a
  timer while it is open (the Android screen reloads). An incoming entry
  that expires before it was seen (started by the 7-day rule, not by
  `mark_seen`) becomes ExpiredUnseen, not Expired (Р85 б).
- **Which entries.** A per-contact list `chat-dl` holds every timed entry
  not yet expired: its seq, its recorded (incoming) or written (outgoing)
  time, its start time or "not started", and its timer. The purge checks
  every entry of the list each time, so it reads the timed entries, not
  the history; a step back of the clock can make any of them due under
  rule б. The entry is the record and `chat-dl` an index of it, written
  in the same transaction; where they differ the entry wins and the next
  purge rewrites the index.
- The purge keeps the `seen:` record and the `chat-i` index (ids only).

Offline phones: an app that is not running deletes nothing; the purge
happens at the next start or background round, and reads hide the text
until then. On the relay an undelivered envelope lives up to 7 days
regardless of the timer (it is ciphertext).

## 8. Storage

### 8.1 Records

| key | record | new or changed |
|---|---|---|
| `chat-e.v1.<P>:<seq>` | entry: `ENTRY_VERSION` 2 adds `timer_secs(4)` and `started_ms(8)`: for an outgoing entry the time of its commit (the timer's start if timed; the 24-hour offer counts from it), for an incoming one the timer's start, 0 = not started; state codes 7 Deleted, 8 Expired and 9 ExpiredUnseen (an incoming text that expired before it was seen, Р85 б); all three final. Version 1 is still read | changed format |
| `chat-x:v1/<P>/<id>` | marker of a DELETE for a text not yet here: `written_ms(8)` | new |
| `chat-xl:v1/<P>` | the contact's marker ids in order, for the cap | new |
| `chat-d:v1/<P>` | the sender's pending-deletion set: each id with its added time; the pending DELETE's client id, message id and the ids it names; the time of the last re-commit (rate limit) | new |
| `chat-t:v1/<P>` | the local setting for own texts to P: `timer_secs(4)`, 0 = off (Р79 а) | new |
| `chat-dl:v1/<P>` | timed entries not yet expired: seq, recorded or written time, start time (0 = not started), `timer_secs` | new |

Each new namespace is added to the switch's table (`switch.rs:109-171`)
as `Fate::New`, and to `delete_contact`'s list (`chat.rs:1254-1276`), so
deleting a contact removes them. The meta record (`chat.rs:481-535`) is
not changed.

`ChatEntryState` is a UniFFI enum (`chat.rs:134-163`, codes `:165-189`);
codes 7, 8 and 9 are new variants the Kotlin code must handle.

### 8.2 Wipe, not mark only (Р78)

Owner's decision Р78 а: a deleted or expired entry stays as a **tombstone**: the
same seq, `outgoing`, the new state, `at_ms`, the message id, and an empty
text. It keeps the history's seqs contiguous, which the paging relies on
(`chat.rs:292-294`), keeps the `chat-i` index pointing at it (so a late
copy is recognised as already seen), and lets the screen show a
placeholder (Р77). Tombstones are never collected in this design, so
`at_ms` and the ids form a **permanent log** of when each message was sent
or received and later removed, as `seen:` and `sendid:` already do for ids
(`docs/S2-B2-DURABLE-MESSAGING.md:682-684`). A Deleted tombstone is
shown as a line, "This message was deleted" on both phones (Р77 а); an
Expired one is hidden (Р78 а), except an incoming text that expired
before the chat was seen: it becomes ExpiredUnseen and shows the line "A
disappearing message expired before you read it" (Р85 б).

Every rewrite that removes text is written as a **delete of the entry key
followed by a put** in the same transaction, not as an overwrite: the
store's overwrite is an UPDATE (`core-storage/src/lib.rs:462-466`), and
only a DELETE is shown to leave no ciphertext in the file
(`core-storage/src/lib.rs:989`). A code PR adds a test that the old
ciphertext is absent from the database file after a tombstone write
(section 11). Earlier rewrites of the same entry by `advance_in`
(`chat.rs:607`) are overwrites as well: if an UPDATE leaves the old cell,
copies of the text are in the file before the tombstone, so the test
takes the entry through its usual state changes first and checks the file
after the tombstone. The journal residue of section 2 remains.

Gone after deletion: the text in the history, the inbox record's
plaintext, the outbox record's ciphertext if the text was still pending
(abandoned).

### 8.3 Android

The app stores no messages itself (section 3). After a deletion, a
received DELETE, or a purge, the conversation screen reloads its entries
so the in-memory copy is dropped (the old Kotlin strings stay until the
garbage collector reclaims them; section 2). A shown "New message"
notification for a message deleted before it was opened may be cancelled
by the next round; it carries no text either way.

## 9. Migration and versioning (Р83)

The new types are unknown to every build before this update. A version-3
build without them discards each one, acknowledges it locally and sends no
receipt (`inbox.rs:526-532`). After that phone updates, the sender's
retransmission is a duplicate that is not answered, because no receipt was
committed for it (`inbox.rs:590-598`). So, `INFERRED` from those lines and
as `docs/NET-MESSAGING.md:712-720` found for padding:

- a TIMED_TEXT sent to an old build is never shown, not even after it
  updates, and is retransmitted until the sender cancels it or, once the
  sender's copy has expired, until the give-up (7.2);
- a DELETE sent to an old build is retransmitted until the give-up
  (5.5) and never applied.

Owner's decision Р83 а: no protocol version bump and no capability signal. Both
of the Owner's phones update; both features are off by default (timer off,
so texts stay type 5; "delete for everyone" explained as needing the
contact's app updated). The cost is confined to a user who turns the
features on before the other phone updates. This fits Р74 б ("while the
Owner is the only user"). Before the first install by anyone else, a
capability signal must be added, because from then on any new payload type
has the same problem (`docs/NET-MESSAGING.md:724-726` already says a later
change needs "new type codes or a capability signal").

The alternative not taken, a version 4 (Р83 в), would not need a hard switch: the repo has
a per-contact version floor and a hold, built for a build that knows two
versions and inert today (`crates/mobile-ffi/src/version_floor.rs:1-18`;
`docs/PQ-VERSION-FLOOR-DESIGN.md`). Its cost is that the version is bound
into the rekey transcript and the first contact's labels (Р70 а,
`docs/PQ-REKEY-V3-DESIGN.md:404`), so a new version is a cryptographic
change, with new bundle and handshake bytes and two live versions to test.

With (а) the session's version byte stays 3, the handshake and bundle are
unchanged, no session is retired, nothing in flight is lost. Going back to
a build without this update is not supported: it reads an entry of
version 2 as corrupt (`chat.rs:439-442` refuses any version but 1).

**Changes a code PR makes beyond new types and records**, to be named in
its body: the `advance_in` and `OpenSeqs` rules for the final
states (6.1); `given_up_text` covering Deleted (6.1); GONE's filter
(5.5); the time-based outbox give-ups, for a DELETE (5.5) and for an
outgoing timed text whose sender copy expired (7.2), and the re-commit
rate limit, all new kinds of rule; three new `ChatEntryState` codes in the
UniFFI surface (8.1); the read-time expiry filter and the unread count and
preview skipping hidden entries (7.5); `mark_seen` called only while the
chat screen is shown, an Android lifecycle change (7.2). No new `core-protocol` entry
point is needed with the order of 6.2; one would be needed if the Owner or
a reviewer wants a DELETE applied in a single transaction.

## 10. Security review items

For the reviewers of the code PR (`arcium-security-review`,
`engineering-code-review`, Arcium 2 at rung 4):

1. Rule D1: every lookup by a received id goes only through the sending
   contact's incoming index, its inbox records that decode as TEXT or
   TIMED_TEXT, and its markers. A mutation that consults the outgoing
   index, another contact, or a non-text inbox record must fail a test.
2. Order in `settle` (6.2): chat writes, inbox acknowledgements, receipt,
   acknowledgement of the DELETE; each repeatable.
3. Bounds: ids per DELETE (256); markers per contact (cap, no expiry);
   one pending DELETE per contact; re-commits at most once an hour; the
   time-based give-ups (DELETE; expired outgoing timed text); TIMED_TEXT
   timer 0 refused.
4. A received TIMED_TEXT's timer applies to that text only; nothing a
   contact sends changes this device's setting or the timer of its own
   texts (Р79 а).
5. GONE abandons DELETE messages; a reset re-commits from the
   per-contact records; neither loops faster than the rate limit.
6. `chat-d` reconciliation: a receipt removes exactly the ids of the
   DELETE it acknowledges; a crash between `acknowledge_outgoing` and the
   `chat-d` write is repaired by the next round.
7. Deleted, Expired and ExpiredUnseen are final; no path (a late receipt, `refresh`,
   `cancel_text`) brings text back or moves the state.
8. No plaintext is left behind on the paths this design controls:
   history text, inbox record, outbox ciphertext, the screen's state after
   reload. Writes that remove text are delete-then-put.
9. The 24-hour offer (6.1) and the 8-day window (6.2) of Р76 б, and the
   clock rule of 7.3, including a clock before 1970 (`this_second`
   returns 0, `network.rs:1030-1033`), a far-future reading, a step back
   (lifetime below 3T), and the purge checking every timed entry each
   time (7.5).
10. Reads never return an expired text, and the expiry filter itself
    writes nothing; the unread count and preview skip hidden entries.
11. The client id byte `d` is reserved and refused by the raw
    `send_message`.
12. The switch namespace table and `delete_contact` name every new record.
13. UI text claims only what section 2 and 5.5 allow ("received the
    request", never "deleted on their phone").
14. Classes (`python3 -B .claude/qc/qc.py classify <base>`): expected
    PROTOCOL, DURABLE_STATE, NETWORK, FFI, ANDROID_LIFECYCLE; rung 4
    regardless (a wire and record format change, CLAUDE.md "Обращение с
    криптокодом").
15. `mark_seen` runs only while the chat screen is shown; a text that
    arrives under another screen does not start its timer (7.2).

## 11. Test plan

Names a code PR must add (Rust unless marked; each with a mutation that
makes it fail):

- `wire`: `delete_and_timed_text_round_trip_and_fill_their_bucket`;
  `malformed_delete_and_timed_text_are_unknown` (0 ids, 257 ids, wrong
  length, timer 0 in TIMED_TEXT); `type_twelve_is_unknown`;
  `types_one_to_four_and_control_types_are_not_reused`.
- `client_id`: `delete_ids_are_reserved`;
  `a_recommitted_delete_gets_a_new_client_id`.
- `tests::delete`:
  `a_delete_removes_the_text_on_both_phones_and_leaves_tombstones`;
  `a_delete_cannot_name_the_receivers_own_message`;
  `a_delete_cannot_name_another_contacts_message`;
  `a_delete_cannot_name_a_pending_open_receipt_or_carrier`;
  `a_delete_before_its_text_keeps_the_text_from_being_shown`;
  `a_delete_and_its_text_in_one_round_leave_no_plaintext_in_the_inbox`;
  `a_duplicate_replayed_or_superseded_delete_changes_nothing`;
  `markers_are_capped_oldest_first`;
  `one_pending_delete_per_contact_names_the_union`;
  `a_receipt_removes_exactly_the_ids_of_its_delete`;
  `a_crash_between_acknowledge_outgoing_and_chat_d_is_repaired`;
  `gone_abandons_a_delete_and_a_new_one_is_committed_at_most_hourly`;
  `a_reset_recommits_the_pending_deletions`;
  `an_unanswered_delete_is_given_up_after_the_period`;
  `the_give_up_abandons_or_replaces_the_pending_delete`;
  `deleted_is_final_and_a_late_receipt_does_not_move_it`;
  `a_queued_entry_with_a_committed_message_is_deleted_for_everyone`;
  `delete_for_everyone_is_offered_only_for_24_hours`;
  `a_delete_outside_the_window_is_receipted_and_ignored`;
  `process_death_at_each_step_of_a_delete_loses_nothing` (real process
  deaths at crash points, as `tests::rekey` does).
- `tests::expiry`:
  `a_timed_text_expires_on_both_phones_by_each_ones_clock`;
  `the_receivers_timer_starts_at_mark_seen_or_seven_days_after_it_was_recorded`
  and `timed_texts_of_a_chat_never_opened_still_expire` (per Р80);
  `a_clock_step_back_keeps_a_copy_less_than_three_timers` and
  `a_clock_step_forward_deletes_early` (per Р81);
  `the_purge_expires_an_entry_made_due_by_a_clock_step_back`;
  `the_expiry_filter_hides_an_expired_text_and_writes_nothing`;
  `an_expired_unseen_text_leaves_its_line_and_counts_as_unread`;
  `a_text_expired_after_it_was_seen_is_hidden`;
  `an_expired_outgoing_timed_text_is_given_up_after_the_period`;
  `a_timer_change_applies_only_to_later_texts`;
  `a_sender_copy_expiring_in_the_outbox_is_still_delivered`;
  `process_death_during_a_purge_loses_nothing_and_leaves_no_text`;
  `a_received_timed_text_never_changes_the_own_setting`.
- `core-storage`: `an_entry_rewritten_through_its_states_then_tombstoned_leaves_no_old_ciphertext`.
- Storage: `entry_v1_is_still_read_and_v2_round_trips`;
  `delete_contact_removes_every_new_record`; the switch table test
  extended.
- Mixed builds (as `tests::needs_update`): a TIMED_TEXT and a DELETE to a
  build that does not know them are discarded unreceipted there, and the
  sender gives a DELETE up after the period.
- Android (instrumentation): the screen reloads after a received DELETE
  and after a purge; a Deleted entry is shown as "This message was
  deleted", an Expired one is hidden and an ExpiredUnseen one shows "A
  disappearing message expired before you read it"; no timer set by
  default;
  "delete for everyone" not offered after 24 hours; a text that arrives
  while Settings is open on top of the chat does not start its timer.

## 12. What this design does not establish

- That any of it works: nothing is built or run. Every behaviour above is
  `INFERRED` from the code it would extend.
- Protection against a relay that withholds: one that holds the text and
  drops every DELETE until the sender gives up gets the text shown after a
  fixed 8 days, with "deletion not confirmed" and undelivered short texts
  as the sender's only signs;
  one that delivers the DELETE must outlast 1,024 later markers
  (section 2).
- Erasure from flash storage: the journal residue, wear levelling and the
  UPDATE case of `secure_delete` (section 2) are not measured on a phone
  (`NOT_VERIFIED`: needs device forensics).
- That Kotlin strings holding a deleted text are gone from memory
  (`NOT_VERIFIED`: H-8).
- Anything about the contact's phone beyond what an unmodified app does.
- The behaviour of other messengers (Signal's 24-hour window and
  read-started timers are cited in the crypto chat's analysis from search
  summaries; `NOT_VERIFIED`, sources not opened here).
- That no stored raw client id starts with `d` on the Owner's
  phones (`NOT_VERIFIED`; raw ids come only from tests and a debug
  provider).
- A capability mechanism for a later release (named, not designed).

## 13. Questions for the Owner and the decisions

The Owner answered Р76–Р84 on 2026-12-15 (continuity journal D-398),
each with the recommended option. The questions are kept as they were
asked, with the decision after each. Р85, which a second read found
after those decisions, the Owner answered the same day (D-400).

**Р76 — Is there a time limit for "delete for everyone"?**
- а) No limit. Weak point: the contact can at any time remove its whole
  side of an old conversation from your phone.
- **б) 24 hours after sending (recommended).** The sender's app offers it
  for 24 hours; the receiving app accepts a DELETE for an entry it recorded
  no more than 8 days ago (24 hours + 7 days for a phone offline that
  long), counted as a distance in either direction of its own clock (rule
  б of 7.3). Weak points: an old message cannot be taken back; a modified
  sender gets the full 8 days; a text not yet recorded (still in the inbox
  or announced only by a marker) has no receive time, so the window does
  not apply to it; an out-of-window DELETE is still receipted, so the
  sender's "received the request" does not mean it was applied.
- в) Only until the contact's phone has received it. Weak point: delivery
  is usually seconds, so the option is almost never available.

**Owner's decision (Р76 б, D-398).**

**Р77 — What does a deleted message leave in the chat?**
- **а) A line "This message was deleted" on both phones (recommended).**
  Weak point: shows that something was deleted and when; and the contact
  can create such lines at will for its own texts (5.4).
- б) Nothing. Weak point: gaps go unnoticed, so a contact can silently
  rewrite what you saw; the receiving phone still keeps ids.

**Owner's decision (Р77 а, D-398).**

**Р78 — How is a deleted or expired entry stored and shown?**
- **а) Tombstone: the entry keeps its place and ids, the text is removed;
  never collected; a Deleted one shown as a line, an Expired one hidden
  (recommended).** Weak point: ids and times remain for good, a permanent
  log of when messages were exchanged.
- б) As а, but Expired tombstones also shown. Weak point: a chat with a
  short timer fills with "expired" lines.
- в) The entry record is deleted and the history readers skip gaps. Weak
  point: changes the paging rule "seqs are contiguous" and every reader; a
  late copy is recognised only through `seen:`.

**Owner's decision (Р78 а, D-398).**

**Р79 — What carries the timer?**
- **а) Each text only; each side's setting is local and applies to its own
  texts (recommended).** Weak point: the two directions can use different
  timers; a change reaches the contact only with the next text.
- б) A setting message only. Weak point: if it is lost or late, the
  phones delete at different times and neither knows.
- в) Each text, plus a shared setting message. Weak points: the contact
  can change how long your own future texts live on your phone; a shared
  counter needs a bound so it cannot be pinned (found by this draft's
  review; the bound is not part of the design, since в was not taken);
  one more type.

**Owner's decision (Р79 а, D-398).**

**Р80 — When does the receiver's timer start?**
- а) When the text arrives. Weak point: it can disappear before it is read.
- б) When the chat is marked seen. Weak points: an unread text stays on
  the phone indefinitely; "seen" is per chat, so opening it starts texts
  not scrolled to.
- **в) When seen, but no later than 7 days after arrival (recommended).**
  Weak points: as б for the per-chat start; an unread text can disappear
  unread after 7 days; the 7 days are a clock rule (Р81).

**Owner's decision (Р80 в, D-398).**

**Р81 — Which clock rule ends a timer?**
- а) Plain deadline (start + timer). Weak point: a clock set back by B
  keeps the text B longer, without bound.
- **б) Distance in either direction, as the prekey, rekey and switch rules
  already do (recommended).** Weak point: one step back can make a copy
  live up to about 3× its timer; a step forward deletes early.
- в) Highest clock reading ever seen. Weak point: one wrong future date
  deletes every timed text at once and stays.
- г) Time since boot within one boot, rule б across reboots. Weak point:
  more code, a platform clock and a boot id; the gain is only against
  steps within one boot.

**Owner's decision (Р81 б, D-398).**

**Р82 — Does a new timer setting apply to texts already sent?**
- **а) No, only to later texts (recommended).** Weak point: earlier texts
  keep their longer (or no) timer.
- б) Yes. Weak point: either side could shorten the life of the other's
  past messages: "delete for everyone" without its rules.

**Owner's decision (Р82 а, D-398).**

**Р83 — How do the phones know the other side understands the new types?**
- **а) They do not: both phones are updated first, the features are off by
  default (recommended while you are the only user).** Weak point: a timed
  text sent before the other phone updates is lost for good; a capability
  signal is owed before anyone else installs the app.
- б) A one-off "features" message in each session; the new types are used
  only after the contact's arrives. Weak point: one more message type and
  state now, and it must itself not be retransmitted forever to an old
  build.
- в) Protocol version 4, using the per-contact version floor already built
  for two versions (no hard switch). Weak point: the version is bound into
  key derivation (Р70 а), so it is a cryptographic change with new bundle
  and handshake bytes and two live versions.

**Owner's decision (Р83 а, D-398).**

**Р84 — How long is an unanswered DELETE (or TIMER) retransmitted?**
- **а) As long as the receiver could still apply it: 8 days with Р76 б,
  30 days with Р76 а; then "deletion not confirmed" (recommended).** Weak
  point: a contact offline longer never gets it; GONE or resets can make
  it re-committed up to once an hour in that time, each leaving a small
  permanent record.
- б) Until the user cancels it. Weak point: an old build never answers, so
  it is sent forever, and re-commits after GONE grow records without end.

**Owner's decision (Р84 а, D-398).**

**Р85 — Should an incoming text that expired before it was seen leave a
trace?** With Р79 а the sender chooses the timer, with Р80 в an unseen
text starts after 7 days, and with Р78 а an Expired entry is hidden; so a
contact's text can leave the chat without the receiver ever having seen
it or knowing it existed. Р77 а was chosen so that deletions are not
silent; this is the same gap for expiry.
- а) No: every Expired entry is hidden, as Р78 а. Weak point: an unread
  timed text vanishes 7 days plus its timer after the receiving phone
  recorded it, without a trace.
- **б) Yes, only that case (recommended).** An incoming timed text that
  expired before the chat was seen leaves a line "A disappearing message
  expired before you read it"; one that expired after it was seen stays
  hidden, as Р78 а. Weak points: one more state for the code; the line
  shows that a message existed and when, as a Deleted line does; "seen"
  is per chat (7.2), so in a chat that was opened a text never scrolled
  to counts as seen and still vanishes without a trace, as does one with
  a very short timer that was on screen for a moment.
- в) Every Expired entry shown as a line (Р78 б, not taken). Weak point: a
  chat with a short timer fills with lines.

**Owner's decision (Р85 б, D-400).**
