# Per-contact version floor and the hold before confirmation: design

**Status: implemented** in `crates/mobile-ffi/src/version_floor.rs` and
its callers, as the first code step of version 3 (owner's decision Р66 б,
section 9). In a build that knows version 2 only it changes nothing a user
sees (section 1); its two-version behaviour is tested only on a made-up
configuration, a core set to act as a build of other versions while it
parses and derives version 2 (`crates/mobile-ffi/src/tests/version_floor.rs`).
The text below is the design as written; where it cites code it cites
`f85553c`. *(Note 2026-12-15: since PR #321 the build knows version 3 only,
and "version 2" in the paragraph above reads "version 3": the floor of every
contact is 3, no record is written and no session is held; the tests act as builds of versions 4 and 3, and of 3 or 4 with 2
(`crates/mobile-ffi/src/version_floor.rs`, `src/tests/version_floor.rs`). A
session's version is read from its record (`Session::protocol_version`), not
from a build constant. `x3dh_initiate_v2` named in section 3 was removed
(Р75 а); the call is `x3dh_initiate_for` with `HandshakeVersion::V3`.)*
*(Note 2026-12-20: section 4's references to the start paths, to
`start_session`'s session check and to `FLAG_PEER_RESET`, and the text on
where a handshake below the floor is refused (sections 3.3 and 4), were
read again at `main` `2450cc8` and cite it; the code they cite is the same
at `8aef3e6`. Every other `path:line` still cites `f85553c`.)*

It is step 4 of
`docs/PQ-HANDSHAKE-V2-DESIGN.md` section 10: the stored per-contact floor
(rule 5 of that document's section 8) and the rule that a session started
below this build's own version sends only its handshake and OPEN until the
contact has confirmed it (rule 3, finding N1). Written against `main`
`f85553c`; every `path:line` below was read at that commit.

Inputs: rules 3 and 5 and the N1 paragraph of the version-2 design
(section 8); the research chat's note G3 on PR #309 (N1 "returns with
version 3 and belongs to the stored contact-floor PR"); the downgrade
protection of Signal's SPQR (section 6 below; the idea only, its code is
AGPL and none of it is used here).

Evidence labels are those of `CLAUDE.md`.

## 1. What this is for, and what it changes today

The version-2 design allows, for a later version N+1, a time when two
versions are live: a build of N+1 publishes N+1, answers only N+1, and may
still *start* a session at N with a contact whose signed bundle is of
version N (rule 3). Two things can then go wrong, and this design closes
both:

1. **A relay holds a contact on the old version.** It keeps serving the
   contact's last genuine version-N bundle after the contact moved to N+1.
   Without a stored floor, this device starts at N again and again.
2. **Texts leave on a session the contact never took (N1).** Today the
   texts queued for a contact are sent right behind the handshake, before
   the contact has answered anything
   (`crates/mobile-ffi/src/network/outbox.rs:146-177`: the handshake while
   the session is not confirmed, then, from line 162, every pending
   message). On a session
   started at N with a contact that answers only N+1, the contact refuses
   it (reason 4) and no session is made, but those texts already lie on the
   relay encrypted under version N: unreadable to the contact, readable to
   whoever later breaks version N.

**In a build that knows only version 2, neither changes anything a user
can see.** The floor of every contact is 2 from the first start (the
build has no other version: `crates/mobile-ffi/src/handshake.rs:94-108`
refuses any other version before parsing), and every session is of the
build's own version, so the hold never applies. The rules matter from the
first build that knows two versions (version 3); their code lands as the
first code PR of version 3 (owner's decision Р66 б, section 9).

## 2. What "version" means here

The version is the first byte of a prekey bundle and of an initiator
handshake (`protocol_version`, 2 today; the second byte is the suite, and
rule 1 gives each version exactly one). A session's version is the version
of the handshake that made it.

That byte is authenticated three times over in version 2: it is in the
signed prekey object (`crates/core-crypto/src/x3dh_v2.rs:268`), in the
transcript hashed into the key derivation (`:361`) and in the root key's
HKDF `info` (`:595`). So a session's own root key is bound to its version,
and a message that authenticates in a session is evidence of that version.

**Rule V (new).** Every later version keeps its version byte in all three:
the signed object, the transcript and the root-key `info`. A version that
dropped it from any of them could not be used to raise a floor, and this
design would not hold for it.

**Rule S (new; the "version mismatch" idea of SPQR, section 6).** A session
never changes version. Every message of a session is processed by the rules
of the session's version; moving to another version is a new session, made
by a new handshake. In particular a version-3 build never sends or accepts a
version-3 control block (PQ rekey) on a version-2 session, and never a
version-2 message on a version-3 session.

**Where a session's version is kept.** Today a stored session has no
version field (`Session`, `crates/core-protocol/src/lib.rs:23-27`); every
stored session is of version 2, because the switch retired all others. The
code PR that brings a second version adds the version to the session record
(a durable format change of that PR, for example within the version-3
ratchet state the research chat's draft names `RATCHET_STATE_V3`); a record
without it reads as version 2. The version is not read from a stored
handshake record: such records need not live as long as their session
(INFERRED; the version belongs with the session it describes).

## 3. The floor

Each pinned contact has a floor: the lowest version this device will start
a session at with that contact.

**Effective floor** = the greater of (a) the stored value and (b) the
lowest version this build can start at (`BUILD_MIN`: 2 for a version-2
build; 2 for a version-3 build while version 2 is still live; 3 for the
build that drops version 2).

**Stored as** one record per contact, key `vfloor:v1/<contact hex>` (64
lowercase hex digits of the contact's X25519 identity key, as
`switchseen:v1/` and the `failed_first` records name a contact), value one
byte: the version. No record means "nothing above `BUILD_MIN` seen". A
record is written only when a raise goes above the effective floor (3.1),
so a version-2 build never writes one.

### 3.1 Raised only from authenticated data

The stored value is raised to N (never set below what it holds) by exactly
these events:

1. **This device starts a session from a bundle of version N.** The raise
   is a side write of the transaction that commits the session
   (`NewSession.extra`), in `ArciumCore::initiate`
   (`crates/mobile-ffi/src/lib.rs:396-475`), which commits through
   `Messenger::create_session_with_first`
   (`crates/core-protocol/src/messaging.rs:212`) for `start_session`, and
   through `create_session` without a first message (`lib.rs:466-468`) for
   the exported `establish_session_initiator` (`lib.rs:271-277`). The check
   of section 4 is made there too, so both paths have it. By then
   the bundle's identity and signing keys equal the pinned card
   (`lib.rs:412-416`) and its signature has verified (`x3dh_initiate_v2`),
   and under rule 2 a device publishes only its own version: the contact
   runs N.
2. **This device accepts a contact's session of version N.** The raise is
   written in the transaction that commits the responder session with its
   first message (`accept_first_message`,
   `crates/core-protocol/src/messaging.rs:399`, via
   `crates/mobile-ffi/src/responder.rs:142`). The first message
   authenticated under a root key bound to N (section 2); the contact
   started at N, so under rule 3 it runs N or N+1. N is the safe value.

**How a raise is written.** Before the session's transaction, while the
instance lock is held (start: `lib.rs:407-411`; accept:
`crates/mobile-ffi/src/messaging_api.rs:331`), the stored record is read;
if N is above the effective floor, the raise is a side write of that
transaction whose precondition, checked inside it, is exactly the bytes
read (or no record), and which puts N. If another `ArciumCore` open on the
same store (another process, for example) changed the record meanwhile
(the instance lock does not exclude it: `lib.rs:407-410`),
the precondition fails, the whole transaction fails, and the start or the
accept is tried again at the next round; so a raise never overwrites a
higher value. If the record cannot be read, no raise is written at all: a
conditional write against an unreadable record never matches
(`crates/core-protocol/src/durable.rs:193-210` and `:263-268`, the path a
session's side writes take), and the effective floor
already reads as the build's own version (3.3), which no raise can exceed.

A contact's handshake recorded beside this device's own unconfirmed
session raises nothing while that session exists; once that session is
given up (a refusal) or a conflict is resolved, it can become a session,
through the accept path of event 2, which raises the floor then.

Nothing else raises it. In particular:

- **Not the version byte of a bundle or handshake before its signature or
  first message has verified.** A bundle of a version this build cannot
  parse cannot be verified at all; it only chooses the wording of a note,
  as today (`crates/mobile-ffi/src/network/chat.rs:691-705`).
- **Not the switch-wait sighting.** The sighting
  (`chat.rs:1907`, `switch_wait_over`) compares the bundle's two keys with
  the card but does not verify its signature (the research chat's G4 on
  #309); a relay can forge it. If the sighting ever verifies the signature,
  it may raise the floor; until then it must not.
- **Not a refusal** of any reason, genuine or forged (version-2 design,
  section 8: a refusal never selects a version and never touches the
  floor).
- **Not an answer of the relay.**

A raise to a version above this build's own cannot happen: this build
verifies only bundles and handshakes of versions it knows.

### 3.2 Lowered only by deleting the contact

The record goes with the contact: `delete_contact`
(`crates/mobile-ffi/src/network/chat.rs:1204-1236`) deletes it with the
other per-contact records, in the same `forget_peer` call. Adding the
contact again from its card starts again from `BUILD_MIN`. A reset of the
session (`reset_session`) keeps the floor: a reset is about a session, the
floor is about the contact.

The switch to version 2 neither reads nor writes the record. The code PR
adds `vfloor:` to `STORE_NAMESPACES` (`crates/mobile-ffi/src/switch.rs:86-135`)
as `Fate::New`, so the switch's own completeness test keeps passing.

### 3.3 A damaged or impossible record

- **Unreadable** (it does not decrypt, or its length is not one byte):
  read as the build's own version. This device then starts no session
  below its own version with that contact, the safe side; the cost is that
  during an overlap it cannot start with that contact until the contact
  updates. Only local corruption or someone who can write the store reaches
  this (outside F-10's scope).
- **Above the build's own version** (the user installed an older build
  over a newer one): no session is started with that contact, and a
  handshake from that contact is refused with reason 4 instead of being
  answered, when the handshake itself is processed (a first message whose
  handshake was recorded before the record rose makes no session and draws
  no refusal at that point: section 4, "Answering a handshake"); the notes
  are today's "update this app" (`NOTE_PEER_NEWER`,
  `NOTE_PEER_NEWER_RESPONDER`, `chat.rs:675-680`). The record is kept.
  Sessions such a build cannot read are outside this design. The contact
  gets the refusal as for any handshake it sent at a version this device
  does not answer: it gives its session up and starts again (version-2
  design, section 8), each time the downgraded device refuses, until the
  user reinstalls the newer build or deletes and re-adds the contact
  (INFERRED; the code PR states what the contact is shown).
- **Below `BUILD_MIN`**: read as `BUILD_MIN`.

## 4. Where the floor is checked

**Starting a session**, in `ArciumCore::initiate` (`lib.rs:403-521`), the
one place both start paths go through: `NetworkMessenger::start_session`
(`crates/mobile-ffi/src/network.rs:538-573`, and the restart paths that
call it) and the exported `establish_session_initiator`. The bundle's
version N must satisfy

    effective floor  <=  N  <=  this build's own version

and N may be at most one below the build's own version (rule 3: nobody
starts two below their own). Otherwise no session is started and the texts
stay queued:

- N below the floor: a note that the contact's app looks older than it
  already showed, which is what a relay replaying an old bundle produces.
  The exact wording is the code PR's; it must not tell the user to update
  their own app.
- N above the build's own version: today's `NOTE_PEER_NEWER`.

This check runs on the version byte before the signature is verified, which
is safe because it can only refuse: it never selects a version that the
verification would not also have to accept.

**Answering a handshake.** Under rule 2 a device answers only its own
version, and a floor raised by this build never exceeds it (3.1). The one
new check is for a stored floor above the build's own version (3.3): such a
handshake is refused with reason 4.

*Added with the switch to version 3* (`docs/PQ-REKEY-V3-DESIGN.md`, step 4
of section 15; a point PR #318's review made mandatory for it): a handshake
of a version below the contact's effective floor makes no session, on
every path that accepts one: on its arrival, beside an established session,
and at the first message that makes the session
(`crates/mobile-ffi/src/version_floor.rs`, `check_answer`). It is refused
with reason 4 when the handshake itself is processed: on its arrival with
no session (`establish_session_responder`, `lib.rs:371-375`; the refusal,
`network/inbox.rs:79-91`) and beside a session (`record_handshake_beside`,
`lib.rs:618-622`; the refusal, `inbox.rs:349` and `:396`). At the first
message there is no refusal. That path is reached only when the floor rose
after the handshake was recorded and, for the first case below, no session
with the contact is held when the first message arrives (for instance a
session made at the floor by another instance on the store, and given up
since; INFERRED: the tests write the record directly). The code then does
this (pinned by tests in `crates/mobile-ffi/src/tests/version_floor.rs`):

- *No session yet.* The promotion fails on the floor
  (`responder.rs:198-199`): no session, no refusal; the round reports the
  error and keeps the message on the relay (`inbox.rs:293-296`, the last
  arm of `take_message`). The contact, still unconfirmed, sends its
  handshake again once its wait has passed; that copy is refused with
  reason 4, and the contact starts again. The kept first message is never
  deleted while the floor stands, the error is reported in every round,
  and each refused restart of the contact leaves one more kept message (a
  refusal goes to one contact at most every 10 minutes, `REFUSAL_INTERVAL`,
  `network.rs:319`). They go when the contact is deleted, or on the relay
  when its retention time has passed (`relay::server::RelayConfig::ttl`, 7
  days by default; not run in a test)
  (`a_floor_raised_after_the_recording_refuses_at_the_next_handshake_and_keeps_the_first_message`).
- *Beside an established session* (the contact's restart, option B).
  `beside_authenticates` answers `false` (`lib.rs:883-893`): the session
  stays, and the message is deleted like any message that does not
  decrypt, with no refusal and no error. The contact's next copy of its
  handshake is refused with reason 4 (recording it beside the session now
  fails on the floor), and the contact starts again
  (`a_restart_below_a_floor_raised_after_its_handshake_leaves_the_session`).

In a build that knows one version all of this can only matter for a
made-up second version, as the status above says of the whole design; the
tests use one.

**An existing session below the stored floor** should not arise within
one build. The stored floor rises only when a session is made (3.1), and
that session is then the contact's session: a start needs no session to exist (`network.rs:543-545`), and a
contact's session accepted while this device holds one replaces it (the
contact's restart, option B; `FLAG_PEER_RESET`, `network/chat.rs:76-80`). A
contact's handshake recorded beside this device's own unconfirmed session
never becomes a session while that one exists
(`crates/core-protocol/src/messaging/beside.rs:1-25`), so it raises
nothing. INFERRED from these paths; the code PR checks it with a test per
path. Two other cases put a session below the *effective* floor and are
not covered by this argument: an update whose build drops version N
(`BUILD_MIN` rises: under rule S that build cannot process sessions at N,
so it has to retire them, as version 2 retired version 1; INFERRED, that
build's design decides), and an older build
installed over a newer one (3.3). If a later version adds a way for two
sessions with one contact to
coexist, this device must send no new text on the one below the floor,
and which device then starts the replacement is a question for that
version's design (the switch answered the like question with Р58 а, Р63 б
and Р64 б).

**Keeping a session when a newer bundle appears.** The floor does not
retire a session at N because the contact's bundle is now of N+1: a
session is replaced only by a new handshake, as today. Whether a build of
N+1 retires its sessions at N, or replaces them over time, is the later
version's decision (version 2 retired all of version 1 at once, K2).

## 5. The hold before confirmation (rule 3, N1)

A session this device started at a version below its own is **held** until
it is confirmed:

- **Confirmed** means what it means today: the initiator session has
  received and authenticated a message from the contact (`has_received`;
  `outbox.rs:146` sends the handshake while `confirmed` is false).
- **While held**, the outbox sends the handshake and the session's OPEN
  message (client id `b'o'` followed by an 8-byte tag of the handshake,
  `crates/mobile-ffi/src/network/wire.rs:365-371`)
  and nothing else: no text, no receipt, no GONE. They stay committed and
  are sent once the session is confirmed, in their order.
- **If the contact refuses** (reason 4 or any other), the session is given
  up as today (`restart_after_refusal`, `chat.rs:649`): its texts are shown
  as not delivered. With the hold they never left the device. Carrying
  them onto the next session instead would be friendlier, but it needs a
  new send record for each (a kept one makes `send` return the old
  message: version-2 design, section 7) and is not part of this design.

Only `start_session` makes a session the hold can work on: it commits the
OPEN with the session, and the outbox is what sends it. The exported
`establish_session_initiator` makes a session with no OPEN, and the raw
`send_message` hands its ciphertext to the caller, outside the outbox. So
`initiate` refuses, on that path, any bundle below the build's own version
(`UnsupportedProtocolVersion`): a session below one's own version is made
only through `start_session`, where it is held.

A session at the build's own version is never held; nothing changes for
it. In a version-2 build no session is below the build's own version, so
the hold never applies there (section 1).

What the hold costs during an overlap: the first texts to a contact still
on N wait one round trip (the contact's answer) before they leave.

## 6. SPQR's downgrade protection, and what is taken from it

What SPQR does, NOT_VERIFIED by the Builder (read from `src/lib.rs` on the `main` branch of
`signalapp/SparsePostQuantumRatchet`, 2026-12-09, by a helper agent's web
fetch; the tag `v1.7.0` of 2026-11-12, commit `3a69df8`, exists, but its
source was not opened, so which release introduced this is NOT_VERIFIED;
the file was not read in full):

- each side's session state keeps a minimum version while the version is
  still being negotiated;
- a side that receives a message of a version above its own sets that
  minimum to its own version ("we shouldn't allow future negotiation to
  drop below our current version"): one-sided, not tied to both sides
  having shown it;
- afterwards a message below the minimum is refused ("Minimum version")
  before any state change, and once negotiation is over a message of any
  other version is refused ("Version mismatch after negotiation");
- the minimum is never lowered on purpose.

What this design takes: a floor that is raised one-sidedly by what a side
has seen of the contact, never lowered (rule 5, already in the version-2
design), and the refusal of any other version within a session (Rule S).

Where it differs, and why:

- **Only authenticated data raises it.** The helper agent did not find
  where SPQR authenticates the version field on the path that raises the
  minimum (INFERRED from its partial read, not a finding about SPQR). Here
  every raise is tied to a verified signature or an authenticated first
  message (3.1).
- **Per contact, not per session.** SPQR's state lives in a session;
  here the floor survives a session reset and is lowered only by deleting
  the contact. A reset therefore cannot be used to get back below it.
- **Versions here are of the whole first contact, not of one ratchet
  feature,** and are fixed for the life of a session (Rule S): there is no
  negotiation inside a session to protect.

## 7. What a relay can still do

- Withhold or delay bundles and handshakes, as today: denial of service.
- Serve an old genuine bundle of version N to a device whose floor for that
  contact is still N (it has not yet made a session at N+1 with the
  contact): the device starts at N, the session is held (section 5), the
  contact refuses it, no text leaves. A denial of service, and no longer a
  later disclosure. It repeats for as long as the relay keeps it up: each
  refusal gives the session up and shows its texts as not delivered
  (`restart_after_refusal`), so the user sees texts fail again and again
  until the relay serves the contact's current bundle.
- Serve that bundle once the floor is N+1: refused at the start
  (section 4), with a note.
- Forge a refusal: no effect on the floor (3.1).

The floor adds nothing on the wire and nothing the relay can observe.

## 8. Tests and mutations the code PR must show

Tests (each must fail on the code before the change, or on a mutation):

- a start at a version below the stored floor is refused and the texts stay
  queued;
- a start from a bundle above the effective floor raises it in the same
  transaction as the session (a crash before the commit leaves neither),
  through `start_session` and through `establish_session_initiator`;
- `establish_session_initiator` refuses a bundle below the build's own
  version; `start_session` accepts it within the floor and holds the
  session;
- a raise loses to a second process that raised the record meanwhile (the
  transaction fails, nothing is lowered); an unreadable record makes no
  raise and no failure;
- an accepted session raises the floor in the same transaction;
- a refusal of each reason leaves the floor as it was;
- the switch-wait sighting does not raise the floor;
- `delete_contact` removes the record; adding the contact again starts at
  `BUILD_MIN`; `reset_session` keeps it;
- an unreadable record reads as the build's own version; a record above it
  refuses every start with `NOTE_PEER_NEWER` and every handshake with
  reason 4; a record below `BUILD_MIN`
  reads as `BUILD_MIN`;
- a held session sends only the handshake and the OPEN; the texts follow
  once a message from the contact authenticates; after a refusal they are
  shown as not delivered and were never sent;
- a session at the build's own version is not held (today's behaviour,
  pinned);
- `STORE_NAMESPACES` names `vfloor:` and the switch's completeness test
  passes.

The tests that need two versions (a start below the build's own version, a
held session) need a second version to exist. Section 9 says when.

Mutations each must catch: the floor goes down; a refusal raises or lowers
it; the sighting raises it; the raise is written outside the session's
transaction; the raise is an unconditional put; the check is skipped on
the `establish_session_initiator` path; a held session sends a text before
confirmation; a session at
the build's own version is held; the record survives `delete_contact`.

## 9. Order of work

The owner decided (Р66 б, 2026-12-09) that the code lands as the first code
PR of the version-3 work, not before it.

1. This design (docs only), its reviews, Arcium 2 on the owner's word.
2. Version 3's design, which applies Rule V and says how version 3 signals
   itself (section 10). Written since: `docs/PQ-REKEY-V3-DESIGN.md`
   (section 4.1 there).
3. The code of this design, as the first code PR of version 3, so that its
   tests use version 3's bundle and handshake as version 3's design defines
   them, not a version invented for the tests. If version 3's parsing is
   not yet in the code at that point, this PR's tests carry minimal
   version-3 objects built to that design, and the claim is only that they
   follow it. Option not taken: the code now, before version 3; in a
   version-2 build it would change nothing a user can see (section 1).
   Weak point of the choice: the version-3 work is one PR longer, and the
   stop condition of the version-2 design ("by the first installation by
   anyone other than the owner, rules 1 to 5 are implemented") rests on
   that work being finished before such an installation, as the owner's
   decision Т2 а already requires of version 3 itself.
4. `docs/NET-MESSAGING.md` and the findings tracker (step 5 of the
   version-2 design). Their version-2 parts need not wait for the
   version-3 work.

## 10. What this design does not establish

- That it is secure. It is a design read against the code at `f85553c`,
  with no model and no proof. The ProVerif models of the version-2 design
  do not cover two live versions.
- That no session can be left below the floor (section 4): INFERRED from
  the paths named there, to be tested in the code PR. Whether a later
  version retires its predecessor's sessions: left to that version.
- How version 3 signals itself: the research chat's version-3 draft leaves
  open whether the handshake's version byte and labels change (its open
  question 5). Rule V requires that version 3 puts its own version byte in
  the signed object, the transcript and the root-key `info`, or this design
  does not apply to version 3.
- Anything about SPQR beyond the parts read (section 6).
