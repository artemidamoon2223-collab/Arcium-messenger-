# "Delete for everyone" and disappearing messages: design

**Status: DRAFT, not approved. Nothing here is implemented.** It is the
design the Owner asked for before the separate update that follows
version 3 (Owner decision Р74 б, continuity journal D-359: "a separate
update right after version 3, while the Owner is the only user; each still
needs its own design, reviews and the Owner's word"). Owner decisions
pending: **Р76, Р77, Р78, Р79, Р80, Р81, Р82, Р83, Р84** (section 13).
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
own clock says the timer has run, and the conversation's setting is
announced with a TIMER message. All of it rests on the other phone running
an unmodified app: the design can make an honest app forget, it cannot
make a dishonest one forget, and it cannot undo what was already read.

## 1. Goals and non-goals

Goals:

- **G1.** The user can remove a text they sent from their own phone and
  ask the contact's app to remove it too.
- **G2.** The user can set a conversation so that texts are removed from
  both phones a set time after they were sent (sender) and read (receiver;
  Р80).
- **G3.** Only the sender of a text can cause its removal on the other
  phone. Neither the relay nor anyone else can.
- **G4.** Removal survives a crash at any point (S2-B2 style: each step
  one transaction, every step repeatable).
- **G5.** The relay learns nothing it does not learn today, beyond one
  more small envelope per deletion or setting change.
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
For disappearing messages: "Both apps delete messages in this chat after
the time you set. This protects the chat if a phone later falls into
other hands. It does not stop the other person from keeping a copy before
then."

| threat or situation | what this design does | what it cannot do |
|---|---|---|
| contact with an unmodified app | wipes the text in its history and inbox | undo a reading, a screenshot (the app sets `FLAG_SECURE`, `android/app/src/main/kotlin/com/arcium/messenger/MainActivity.kt:26`, `SOURCE_VERIFIED`, which stops system screenshots, not a second camera) |
| contact with modified software | nothing: the request is a request | force or verify deletion |
| contact's phone offline | the request waits in the sender's outbox and is retransmitted until the contact's receipt (section 5.5) | delete earlier than the contact's next sync |
| the relay | sees one more envelope of the smallest size (section 5.7) | the relay cannot forge, replay into effect, or read a DELETE or TIMER; it can delay or drop it, and a dropped one is retransmitted |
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
| `cancel_text` gives up a pending text; a copy the relay already holds may still arrive | `chat.rs:1049-1124` | `SOURCE_VERIFIED` |
| The store writes a value with `INSERT … ON CONFLICT DO UPDATE` (an overwrite is an UPDATE) | `crates/core-storage/src/lib.rs:462-466` | `SOURCE_VERIFIED` |
| `delete_contact` deletes a fixed list of per-contact records and the history namespaces | `chat.rs:1254-1276` | `SOURCE_VERIFIED` |
| Every store namespace must be named in the switch's table; a test fails otherwise | `crates/mobile-ffi/src/switch.rs:28-29`, `:109-171` | `SOURCE_VERIFIED` (the test itself not re-run) |
| The Android app keeps no message database of its own: the screen reads `chat_entries_page` and holds the entries in memory | `android/app/src/main/kotlin/com/arcium/messenger/ui/chat/ChatViewModel.kt:128-166`; the list of `android/app/src/main/kotlin` files | `SOURCE_VERIFIED` |
| Clocks: every time rule in the network layer reads this device's wall clock, and the existing rules count a distance "in either direction" | `crates/mobile-ffi/src/network.rs:1016-1033`; `docs/NET-MESSAGING.md:1522-1541`; `docs/PQ-REKEY-V3-DESIGN.md:722-741` | `SOURCE_VERIFIED` |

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
- A `Queued` entry has no message id (`chat.rs:1004-1010`): it never left the
  phone, so deleting it is local only.

The application's id (`app_id`) is not transmitted and is not used on the
wire.

## 5. Wire format

### 5.1 New payload types

| type | name | content | answered with a receipt |
|---|---|---|---|
| 10 | DELETE | `count(2)` then 1–256 message ids of 32 bytes (the RECEIPT/GONE encoding, `wire.rs:405-429`) | yes |
| 11 | TIMED_TEXT | `timer_secs(4, big-endian, ≥ 1)` then the text bytes | yes (as TEXT) |
| 12 | TIMER | `timer_secs(4)`, 0 meaning off, then `counter(8)` (section 7.4) | yes |

`timer_secs` is a duration, not a time: no clock reading crosses the wire,
so the two phones' clocks are never compared (section 7.3). TEXT (type 5)
stays "no timer". The values offered in the UI are a list in the app (for
example off, 5 minutes, 1 hour, 1 day, 1 week, 4 weeks); the wire carries
any value from 1 to 2^32−1 seconds, so the list can change without a wire
change. A receiver applies the value as given, also one its own list
does not offer: it is a duration the sender chose for its own text.

Decoding follows the existing rules: a `len` past the end, a non-zero
fill, a DELETE with 0 or more than 256 ids or a length that is not
`2 + 32·count`, a TIMED_TEXT shorter than 4 bytes or with timer 0, or a
TIMER whose content is not exactly 12 bytes, is `None` (unknown payload).

### 5.2 Sizes

The payload header is 3 bytes and every message costs 118 bytes besides
its payload (`wire.rs:105-115`). `INFERRED` arithmetic from those:

- DELETE naming up to 4 ids: `118 + 3 + 2 + 128 = 251` bytes, the
  256-byte size, the same as a receipt or GONE with as many ids
  (`docs/NET-MESSAGING.md:540-542`). 256 ids: 8,315 bytes, the
  16,384-byte size.
- TIMER: `118 + 3 + 12 = 133` bytes, the 256-byte size.
- TIMED_TEXT: 4 bytes more than a text of the same length, so a text of
  132–135 bytes moves from the 256-byte size to 512 (and likewise at each
  size's edge). The largest text the history accepts (16 KiB) still fits
  the largest size with room to spare (`chat.rs:39` against
  `wire.rs:110`).

### 5.3 Client ids in the outbox

- DELETE: `d ‖ sha256(ids)` (as GONE: the same set gives the same id), plus
  a round suffix for a deliberate re-commit (section 5.5).
- TIMER: `m ‖ counter(8)`, the per-contact counter of section 7.4.
- TIMED_TEXT: the text id space, `t ‖ app_id`, so everything the network
  layer does for a text (refresh, cancel, GONE, receipts, history states)
  applies unchanged.

`is_reserved` (`wire.rs:456-466`) gains `d` and `m`. The raw
`send_message` then refuses ids starting with those bytes; it is called
only by instrumentation tests and a debug provider
(`docs/NET-MESSAGING.md:531-535`). `INFERRED`: no stored raw id starting
with `d` or `m` is known; not checked on the Owner's phones.

### 5.4 Authentication: only the sender can delete

A DELETE or TIMER is a ratchet message of the session with contact P, so
only a holder of that session's keys can produce one (the type byte is
inside the AEAD, as for every payload; `docs/NET-MESSAGING.md:704-707`).
The rule that makes "only the original sender" true is on the receiver:

> **Rule D1.** A DELETE that arrived in P's session acts only on ids found
> (a) in P's incoming index `chat-i:v1/<P>/<id>`, or (b) as a pending
> inbox record of P, or (c) as a marker for P (section 6.3). It never
> looks at outgoing entries, at another contact's records, or at any
> other namespace.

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
  time, within the window of Р76 if the receiver enforces it.

### 5.5 Receipts, outbox, GONE, resets

- A DELETE, TIMED_TEXT or TIMER is answered with a receipt, like a text
  (`inbox.rs:465`), and leaves the sender's outbox on that receipt. A
  duplicate is answered again under the existing rule (`inbox.rs:590-598`),
  since a receipt was committed for it.
- The receiver applies a DELETE (or TIMER) **before** it commits the
  receipt, so a receipt never precedes the effect. Order in `settle`:
  apply (one store transaction), commit the receipt, acknowledge the inbox
  record. A crash anywhere repeats `settle`, which is idempotent
  (`inbox.rs:452-453`).
- **One pending DELETE per contact.** The sender keeps the set of ids it
  asked to delete and has no receipt for in a per-contact record
  (section 8.1). Committing a new deletion gives up the pending DELETE
  message and commits one naming the whole set (up to 256; more wait for
  the next), as the rekey carrier does (`docs/NET-MESSAGING.md:819-823`).
  A contact that never answers cannot fill the outbox.
- **GONE must abandon DELETE and TIMER messages too.** Today GONE
  abandons only `t` and `q` ids (`inbox.rs:511`); a DELETE the contact can
  never decrypt would be sent forever. After GONE the ids stay in the
  per-contact set and a new DELETE is committed (a new ratchet position).
- **A reset or a restart by the contact** gives up the session's pending
  messages. The per-contact set survives (it is not a session record), so
  the next round commits a fresh DELETE on the new session. The same for
  the latest TIMER (section 7.4).
- **An old build never answers** (section 9). A pending DELETE or TIMER
  is given up after 30 days without a receipt and the entry shows
  "deletion not confirmed"; the user may try again. `INFERRED` choice of
  30 days (4 relay TTLs); the Owner may change it.

### 5.6 Replay and reordering

| case | outcome |
|---|---|
| DELETE arrives before the text (ratchet skipped keys, retransmission order, relay order) | a marker is written (6.3); when the text arrives it is accepted by the ratchet and receipted as usual, and the history writes a tombstone instead of the text |
| DELETE and the text in the same round | the text is still an inbox record when the DELETE settles: D1 (b) acknowledges it (deleting its plaintext) and writes the tombstone |
| DELETE after the text was shown | the entry's text is removed (section 8.2) |
| DELETE named twice, or a duplicate DELETE | no effect the second time |
| DELETE for an id never sent | a marker that is never used, dropped by the cap or expiry (6.3) |
| TIMER messages arriving out of order | the higher counter wins (7.4) |
| TIMED_TEXT arriving before a TIMER that changed the setting | the text keeps its own timer; the setting is not inferred from texts |

### 5.7 What the relay sees

A DELETE or TIMER is a 256-byte envelope (DELETE with up to 4 ids), the
size of a receipt, OPEN, a small GONE or a short text. Unlike a receipt it
is not sent in the round a message arrived, so by timing it looks like a
short text. A TIMED_TEXT is a text 4 bytes longer. Nothing about which
message is deleted, or that a timer is set, is visible. `INFERRED`; not
measured.

## 6. Delete for everyone

### 6.1 On the sender

For each outgoing entry the user deletes:

1. `Queued`: local only. The entry is cancelled (no commit happens after
   the mark, `chat.rs:1058-1066`) and becomes a tombstone.
2. `Pending` or `Transmitted`: `cancel_text` first (the relay may still
   hold a copy, so it may arrive), then as 3.
3. `Delivered`, `NotDelivered`, `Cancelled` (any entry with a message id):
   in one transaction, the entry becomes a tombstone (text removed) and
   its id is added to the contact's pending-deletion set; the round then
   commits or replaces the DELETE (5.5).

The sender's UI shows "You deleted this message" and, once the DELETE's
receipt arrives, may say "their app received the request". It must not
say "deleted on their phone".

Deleting incoming messages from one's own phone only ("delete for me") is
the same tombstone write without any message; it can ship with this work
and needs no protocol change.

### 6.2 On the receiver

For each id of a DELETE from P, in one transaction per DELETE:

- found in `chat-i:v1/<P>/<id>` and the entry is incoming: the entry
  becomes a tombstone (text removed, state Deleted);
- found as P's inbox record: the record is acknowledged (its plaintext
  deleted, `seen:` written) and a tombstone entry is appended to the
  history (so the user sees that something was deleted, Р77);
- neither: a marker (6.3).

Then the receipt, then the DELETE's own inbox record is acknowledged.
Window (Р76): if the Owner chooses a window, an id whose entry is older
than the window by this device's clock is ignored (no tombstone, no
marker) and the DELETE is still receipted.

### 6.3 Markers for messages not yet here

`chat-x:v1/<P>/<id>`, holding the time it was written. `record_incoming`
(`chat.rs:1801-1834`) checks it: if present, it writes a tombstone entry
instead of the text, deletes the marker, and the text is marked read as
today. Markers are capped at 1,024 per contact (the oldest dropped first;
a per-contact list record makes the cap cheap, like `OpenSeqs`,
`chat.rs:318-367`) and expire 14 days after they were written (two relay
TTLs: a later copy can only come from a retransmission after the
sender's restart, which a dropped marker then shows). Without a cap, 256
random ids per DELETE would grow the store without bound. `INFERRED`
limits, the Owner may change them.

Residue: a text that arrives after its marker passes through the inbox
record (its plaintext in the store for one round) before the history
drops it.

### 6.4 Crash table (receiver)

| crash after | stored state | next |
|---|---|---|
| DELETE accepted (inbox record), nothing applied | DELETE in the inbox | the round settles it again |
| deletions committed, no receipt | tombstones and markers written | `settle` repeats: deletions are no-ops, the receipt is committed |
| receipt committed, inbox record not acknowledged | as above plus receipt | `settle` repeats: receipt exists (`AlreadyPending`/`AlreadyAcknowledged`), the record is acknowledged |
| marker written, then the text accepted, crash before history | text in the inbox, marker present | `refresh` records a tombstone and marks it read |

Sender: the tombstone and the pending-set entry are one transaction; the
DELETE message is committed later by the round from the set, so a crash
between them only delays it. `INFERRED` from the S2-B2 transaction rules
(`docs/S2-B2-DURABLE-MESSAGING.md:66-103`).

## 7. Disappearing messages

### 7.1 What carries the timer (Р79)

Recommended: each timed text carries its own timer (TIMED_TEXT), and a
change of the conversation's setting is announced by a TIMER message. The
receiver deletes each text by the timer in that text, so a lost or late
TIMER never makes a text live longer than its sender asked. The TIMER
message keeps both phones' setting (and the line "timer set to 1 day" in
both chats) the same without waiting for the next text.

### 7.2 When the timer starts (Р80)

- **Sender:** when the text is committed (leaves `Queued`), not when it is
  queued, so a text can never expire before it was encrypted; and not on
  the receipt, so an undelivered text does not stay forever. If the
  sender's copy expires while the message is still in the outbox, the
  entry becomes a tombstone and the ciphertext is still delivered; the
  receiver then applies its own timer.
- **Receiver** (Р80, recommended в): when the conversation is shown
  (`mark_seen`, which sets `seen_seq` for the whole conversation,
  `chat.rs:1043-1047`), and in any case no later than 7 days after the
  text was recorded. So a read text lives its timer after reading, and an
  unread one does not stay on the phone indefinitely.

The two copies therefore disappear at different times: the receiver's
later by the delivery delay and the reading delay. That is inherent and
the UI should not suggest one moment for both.

### 7.3 Whose clock (Р81)

Each phone uses only its own wall clock for its own copy: the start time
and the deadline are local records, never sent. Clock skew between the two
phones therefore does not matter (`INFERRED`). What matters is a step of
this phone's clock between the start and now:

- recommended (б): the timer has run when the distance between the start
  and now is at least the timer, **in either direction**, as the signed
  prekey's rotation, the rekey schedule and the switch's wait already
  count (`network.rs:1016-1024`; `docs/NET-MESSAGING.md:1522-1541`;
  `docs/PQ-REKEY-V3-DESIGN.md:722-741`). A step forward deletes early; a
  step back of B delays deletion by at most B, and a step back larger than
  the time left deletes at once; a single step can make a copy live at
  most about twice its timer. A frozen clock stops expiry, as it stops
  every other time rule (`INFERRED` from the arithmetic).
- The phone's owner can always keep a text longer (a screenshot, a
  modified app); the clock rule protects against accident and against a
  later holder of the phone, not against its owner.

### 7.4 The conversation setting

A per-contact record holds `timer_secs` and a counter. Changing the
setting increments the counter, writes the record and commits a TIMER
(`m ‖ counter`). A received TIMER is applied if its counter is higher than
the stored one; on equal counters (both changed at once) the setting of the
device with the greater identity key wins, the rule Р72 а already uses for
who starts a session (`docs/NET-MESSAGING.md:1650-1654`). Each applied
change appends a system line to the history ("the timer was set to 1 day
by …"). The counter is carried in the TIMER after `timer_secs` (section 5.1).
`INFERRED` design.

Texts already sent keep their own timer (Р82, recommended а). A
retroactive change would let either side shorten the life of the other's
past messages, which is "delete for everyone" in disguise and outside its
rules.

### 7.5 Purging

Expired entries are purged:

- at the start of every `sync_conversations` round and every
  `chat_entries_page`, `chat_entries`, `conversation` and `conversations`
  call (a read never returns an expired text, even if the purge has not
  run since);
- on a timer while a conversation is open (the Android screen reloads);
- at app start before anything is shown.

A per-contact list of deadlines (ascending) lets the purge read only what
is due, not the history (like `OpenSeqs`). The purge removes the entry's
text (tombstone, Р78), and the inbox record of the same id if it is still
pending. It keeps the `seen:` record and the `chat-i` index (ids only).

Offline phones: an app that is not running deletes nothing; the purge
happens at the next start or background round. On the relay an
undelivered envelope lives up to 7 days regardless of the timer (it is
ciphertext).

## 8. Storage

### 8.1 Records

| key | record | new or changed |
|---|---|---|
| `chat-e.v1.<P>:<seq>` | entry: `ENTRY_VERSION` 2 adds `timer_secs(4)`, `started_ms(8)` (0 = not started) and `deadline_ms(8)`; state codes 7 Deleted and 8 Expired. Version 1 is still read | changed format |
| `chat-x:v1/<P>/<id>` | marker of a DELETE for a text not yet here: `written_ms(8)` | new |
| `chat-xl:v1/<P>` | the contact's marker ids in order, for the cap | new |
| `chat-d:v1/<P>` | the sender's pending-deletion set: ids with no receipt yet, and when each was added | new |
| `chat-t:v1/<P>` | the conversation timer: `timer_secs(4) counter(8)` | new |
| `chat-dl:v1/<P>` | ascending `(deadline_ms, seq)` pairs of entries with a timer | new |

Each new namespace is added to the switch's table (`switch.rs:109-171`)
as `Fate::New`, and to `delete_contact`'s list (`chat.rs:1254-1276`), so
deleting a contact removes them. The meta record (`chat.rs:481-535`) is
not changed: the timer gets its own record, so no meta migration is
needed.

### 8.2 Wipe, not mark only (Р78)

Recommended (а): a deleted or expired entry stays as a **tombstone**: the
same seq, `outgoing`, the new state, `at_ms`, the message id, and an empty
text. It keeps the history's seqs contiguous, which the paging relies on
(`chat.rs:292-294`), keeps the `chat-i` index pointing at it (so a late
copy is recognised as already seen), and lets the screen show a
placeholder (Р77).

Every rewrite that removes text is written as a **delete of the entry key
followed by a put** in the same transaction, not as an overwrite: the
store's overwrite is an UPDATE (`core-storage/src/lib.rs:462-466`), and
only a DELETE is shown to leave no ciphertext in the file
(`core-storage/src/lib.rs:989`). A code PR adds a test that the old
ciphertext is absent from the database file after a tombstone write
(section 11). The journal residue of section 2 remains.

Kept after deletion: the `seen:` and `sendid:` records (ids only;
`docs/S2-B2-DURABLE-MESSAGING.md:682-684`), the tombstone, markers until
they expire. Gone: the text in the history, the inbox record's plaintext,
the outbox record's ciphertext if the text was still pending (abandoned).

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
  updates, and is retransmitted until the sender cancels it;
- a DELETE or TIMER sent to an old build is retransmitted until the 30-day
  give-up (5.5) and never applied.

Recommended (а): no protocol version bump and no capability signal. Both
of the Owner's phones update; both features are off by default (timer off,
so texts stay type 5; "delete for everyone" offered in the menu but
explained as needing the contact's app updated). The cost is confined to a
user who turns the features on before the other phone updates. This fits
Р74 б ("while the Owner is the only user"). Before the first install by
anyone else, a capability signal (option б) must be added, because from
then on any new payload type has the same problem
(`docs/NET-MESSAGING.md:724-726` already says a later change needs "new
type codes or a capability signal").

The session's version byte stays 3, the handshake and bundle are
unchanged, no session is retired, nothing in flight is lost. Going back to
a build without this update is not supported: it reads an entry of
version 2 as corrupt (`chat.rs:439-442` refuses any version but 1).

## 10. Security review items

For the reviewers of the code PR (`arcium-security-review`,
`engineering-code-review`, Arcium 2 at rung 4):

1. Rule D1: every lookup by a received id goes only through the sending
   contact's incoming index, inbox and markers. A mutation that consults
   the outgoing index or another contact must fail a test.
2. Order in `settle`: effect, then receipt, then acknowledgement; each
   repeatable.
3. Bounds: ids per DELETE (256), markers per contact (cap and expiry),
   pending-deletion set (one pending DELETE per contact), TIMER values
   (any u32 accepted; a value of 0 in TIMED_TEXT refused).
4. GONE abandons DELETE and TIMER messages; a reset re-commits from the
   per-contact records.
5. No plaintext is left behind on the paths this design controls:
   history text, inbox record, outbox ciphertext, the screen's state after
   reload. Writes that remove text are delete-then-put.
6. The clock rule of 7.3, including a clock before 1970 (`this_second`
   returns 0, `network.rs:1030-1033`) and a far-future reading.
7. Reads never return an expired text, whatever the purge's progress.
8. The client ids `d` and `m` are reserved and refused by the raw
   `send_message`.
9. The switch namespace table and `delete_contact` name every new record.
10. UI text claims only what section 2 allows.
11. Classes the change must be classified under (`python3 -B .claude/qc/qc.py
    classify <base>`): expected PROTOCOL, DURABLE_STATE, NETWORK, FFI,
    ANDROID_LIFECYCLE; rung 4 regardless (a wire and record format change,
    CLAUDE.md "Обращение с криптокодом").

## 11. Test plan

Names a code PR must add (Rust unless marked; each with a mutation that
makes it fail):

- `wire`: `delete_timer_and_timed_text_round_trip_and_fill_their_bucket`;
  `malformed_delete_timer_and_timed_text_are_unknown` (0 ids, 257 ids,
  wrong length, timer 0 in TIMED_TEXT, TIMER of 11 or 13 bytes);
  `types_one_to_four_and_control_types_are_not_reused`.
- `client_id`: `delete_and_timer_ids_are_reserved`.
- `tests::delete`:
  `a_delete_removes_the_text_on_both_phones_and_leaves_tombstones`;
  `a_delete_cannot_name_the_receivers_own_message`;
  `a_delete_cannot_name_another_contacts_message`;
  `a_delete_before_its_text_keeps_the_text_from_being_shown`;
  `a_delete_and_its_text_in_one_round_leave_no_plaintext_in_the_inbox`;
  `a_duplicate_or_replayed_delete_changes_nothing`;
  `markers_are_capped_and_expire`;
  `one_pending_delete_per_contact_names_the_union`;
  `gone_abandons_a_delete_and_a_new_one_is_committed`;
  `a_reset_recommits_the_pending_deletions`;
  `a_delete_outside_the_window_is_receipted_and_ignored` (if Р76 б);
  `process_death_at_each_step_of_a_delete_loses_nothing` (real process
  deaths at crash points, as `tests::rekey` does).
- `tests::expiry`:
  `a_timed_text_expires_on_both_phones_by_each_ones_clock`;
  `the_receivers_timer_starts_at_mark_seen_and_at_most_seven_days_after_receipt`
  (per Р80);
  `a_clock_step_in_either_direction_follows_the_distance_rule` (per Р81);
  `reads_never_return_an_expired_text_before_the_purge`;
  `a_timer_change_applies_only_to_later_texts`;
  `concurrent_timer_changes_converge_by_counter_and_key`;
  `a_sender_copy_expiring_in_the_outbox_is_still_delivered`;
  `process_death_during_a_purge_loses_nothing_and_leaves_no_text`.
- `core-storage`: `a_tombstone_write_leaves_no_old_ciphertext_in_the_file`.
- Storage: `entry_v1_is_still_read_and_v2_round_trips`;
  `delete_contact_removes_every_new_record`; the switch table test
  extended.
- Mixed builds (as `tests::needs_update`): a TIMED_TEXT and a DELETE to a
  build that does not know them are discarded unreceipted there, and the
  sender gives a DELETE up after the limit.
- Android (instrumentation): the screen reloads after a received DELETE
  and after a purge; the placeholder text; no timer offered by default.

## 12. What this design does not establish

- That any of it works: nothing is built or run. Every behaviour above is
  `INFERRED` from the code it would extend.
- Erasure from flash storage: the journal residue, wear levelling and the
  UPDATE case of `secure_delete` (section 2) are not measured on a phone
  (`NOT_VERIFIED`: needs device forensics).
- That Kotlin strings holding a deleted text are gone from memory
  (`NOT_VERIFIED`: H-8).
- Anything about the contact's phone beyond what an unmodified app does.
- The behaviour of other messengers (Signal's 24-hour window and
  read-started timers are cited in the crypto chat's analysis from search
  summaries; `NOT_VERIFIED`, sources not opened here).
- That no stored raw client id starts with `d` or `m` on the Owner's
  phones (`NOT_VERIFIED`; raw ids come only from tests and a debug
  provider).
- A capability mechanism for a later release (named, not designed).

## 13. Questions for the Owner

**Р76 — Is there a time limit for "delete for everyone"?**
- а) No limit. Weak point: the contact can at any time remove its whole
  side of an old conversation from your phone.
- **б) 24 hours after sending (recommended).** The sender's app offers it
  for 24 hours; the receiving app accepts a DELETE for an entry it recorded
  no more than 24 hours + 7 days ago by its own clock (the 7 days allow
  for a phone offline that long). Weak point: an old message cannot be
  taken back; the limit rests on the receiver's clock and an honest app.
- в) Only until the contact's phone has received it. Weak point: delivery
  is usually seconds, so the option is almost never available.

**Р77 — What does a deleted message leave in the chat?**
- **а) A line "This message was deleted" on both phones (recommended).**
  Weak point: shows that something was deleted and when.
- б) Nothing. Weak point: gaps go unnoticed, so a contact can silently
  rewrite what you saw; the receiving phone still keeps ids.

**Р78 — How is a deleted or expired entry stored?**
- **а) Tombstone: the entry keeps its place and ids, the text is removed
  (recommended).** Weak point: ids and times remain.
- б) The entry record is deleted and the history readers skip gaps. Weak
  point: changes the paging rule "seqs are contiguous" and every reader;
  a late copy is recognised only through `seen:`.

**Р79 — What carries the timer?**
- а) Each text only; the setting is local. Weak point: a change reaches
  the contact only with your next text; until then its replies use its
  old setting.
- б) A setting message only. Weak point: if it is lost or late, the
  phones delete at different times and neither knows.
- **в) Each text, plus a setting message (recommended).** Weak point: two
  new types instead of one.

**Р80 — When does the receiver's timer start?**
- а) When the text arrives. Weak point: it can disappear before it is read.
- б) When the conversation is shown. Weak point: an unread text stays on
  the phone indefinitely.
- **в) When shown, but no later than 7 days after arrival
  (recommended).** Weak point: an unread text can still disappear unread
  after 7 days; one more rule.

**Р81 — Which clock rule ends a timer?**
- а) Plain deadline (start + timer, by this phone's clock). Weak point: a
  clock set back keeps the text as long as it stays back.
- **б) The distance between start and now in either direction, as the
  prekey, rekey and switch rules already do (recommended).** Weak point: a
  clock set back can still delay deletion by up to the step; a clock set
  forward deletes early.
- в) The highest clock reading ever seen. Weak point: one wrong reading in
  the future (a mistaken date) deletes every timed text at once and stays.

**Р82 — Does a new timer setting apply to texts already sent?**
- **а) No, only to later texts (recommended).** Weak point: earlier texts
  keep their longer (or no) timer.
- б) Yes. Weak point: either side could shorten the life of the other's
  past messages: "delete for everyone" without its rules.

**Р83 — How do the phones know the other side understands the new types?**
- **а) They do not: both phones are updated first, the features are off by
  default (recommended while you are the only user).** Weak point: a timed
  text sent before the other phone updates is lost for good; a capability
  signal is owed before anyone else installs the app.
- б) A one-off "features" message in each session; the new types are used
  only after the contact's arrives. Weak point: one more message type and
  state now, and it must itself not be retransmitted forever to an old
  build.
- в) A protocol version 4 with a hard switch like version 3. Weak point:
  every session retired and texts in flight lost again, for no gain over
  (а) with one user.

**Р84 — How long is an unanswered DELETE or TIMER retransmitted?**
- **а) 30 days, then "deletion not confirmed" (recommended).** Weak point:
  a contact offline longer than that never gets the request.
- б) Until the user cancels it. Weak point: an old build never answers,
  so it is sent forever and costs one envelope per retransmission.
