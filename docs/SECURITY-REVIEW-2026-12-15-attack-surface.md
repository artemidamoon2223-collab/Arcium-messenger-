# Security review 2026-12-15 — attack surface, protocol states, mode combinations

> **Snapshot, read-only.** Everything below was read at `main` @
> `aa0308f90961519f7489881e1ce8fce54b77e45a` on 2026-12-15. Nothing was
> built, run, tested or changed: every trace is a reading of the source
> (`SOURCE_VERIFIED`) or an inference from it (`INFERRED`); nothing here is
> `RUNTIME_VERIFIED`. Line numbers drift: re-check them at your own commit.
>
> **Not a tracker update.** `docs/SECURITY-FINDINGS.md` is not changed by
> this document; whether and how its items enter the tracker is the Owner's
> decision. Where an item matches a tracker row, the row is named.
>
> **Scope of publication:** by the Owner's rule for this public repository,
> an item rated HIGH or above, now or once a component is deployed as it
> stands, is reported to the Owner directly and not written here.
>
> A review is analysis, not proof. "Not found" below means only that this
> reading, at the coverage stated, did not find it.

## 1. Scope and method

The Owner's order, in this sequence:

1. What a stranger reaches before any identity check: the relay (frames,
   requests, limits) and the phone's parsing of what arrives from the network.
2. Protocol states: handshake, key updates (ratchet and PQ rekey), restart,
   replays and old messages.
3. Mode combinations: with and without Tor, recovery after a crash, upgrade
   from an older version.

How it was done:

- **Attack surface analysis** (the Claude Security plugin's three stages):
  default attack surface, early reachability (pre-authentication, 0-click,
  protocol state machine) and configuration interaction. The stages could not
  start their own independent check, so it was run separately (below).
- **Eight area reviews** by the `arcium-security-review` procedure and its
  threat checklist, on what the stages did not read: durable state and crash
  recovery; upgrade, legacy formats and downgrade; the session state machine;
  the Arcium PSI program and client; the Android app, FFI surface and contact
  cards; the phone's relay client and the Tor route; the remaining messaging
  code; CI and supply chain.
- **Independent check of every finding.** Each candidate went to a separate,
  fresh agent that saw only the claim and its coordinates, never the finder's
  reasoning, and tried to refute it. Only confirmed items are listed. Where
  the finder and the checker rated an item differently, the checker's rating
  is used and the difference is noted.
- All agents ran read-only, without network access. No new attack on
  a cryptographic primitive was looked for (`CLAUDE.md`, «Анализ
  безопасности»); only this project's own code and scheme were checked against
  published attack classes.

**Severity** is the scale of `.claude/skills/arcium-security-review/SKILL.md`
(CRITICAL, HIGH, MEDIUM, LOW, INFO).

## 2. Summary of confirmed items

| ID | Severity | Where | What |
|---|---|---|---|
| AS-1 | MEDIUM | `crates/relay/src/server.rs:874-879` | One client with keys it made itself fills the relay-wide envelope cap; then every SEND is refused, past the 7-day TTL |
| AS-2 | MEDIUM | `crates/mobile-ffi/src/network/chat.rs:1504-1529` | A crash inside `reset_session` sends texts the history already shows `NotDelivered`; their status never corrects |
| AS-3 | MEDIUM | `crates/relay/src/server.rs:451-472` | A V2 relay started on a database a V1 relay served keeps and serves the unauthenticated V1 rows |
| AS-4 | MEDIUM | `android/app/src/main/AndroidManifest.xml:23-31`, `ui/chat/ChatViewModel.kt:126` | Another app on the phone can crash the messenger (and stop background receive) through navigation extras on the launcher intent |
| AS-5 | LOW | `crates/relay/src/bin/arcium-relay.rs:87-90` | Without `--keys` the relay serves V1 (no TLS, no authentication) on any `--listen` address, with a warning only |
| AS-6 | LOW | `crates/relay/src/server.rs:659-665` | Before AUTH, a V2 relay allocates and decodes frames of up to 1 MiB |
| AS-7 | LOW | `crates/relay/src/server.rs:856` | Relay mailbox-map entries are created by any SEND, even a refused one, and never removed |
| AS-8 | LOW | `crates/mobile-ffi/src/network/inbox.rs:79-80` | A handshake nothing has authenticated sets a pinned contact's persistent "could not be accepted" warning |
| AS-9 | INFO | `crates/relay/src/disk.rs:167-186` | The relay's V2 database marker is checked by equality and overwritten on start |
| AS-10 | INFO | `android/.../messaging/MessengerService.kt`, `ui/chat/ChatViewModel.kt:158-167` | Kotlin catches only `CoreException`; any other bridge exception ends the process |
| AS-11 | INFO | `arcium-psi/tests/src/localnet/psi.localnet.ts:462-472` | The only code that fetches the MXE encryption key trusts the RPC answer |
| AS-12 | INFO | `crates/core-crypto/src/rescue.rs:44-47` | `psi_pack_contact` takes a 32-byte hash; the circuit compares the u64 contact hash |
| AS-13 | INFO | `crates/mobile-ffi/src/messaging_api.rs:47-50` | A checkpoint refusal after a message authenticates surfaces as the same error as an authentication failure |
| AS-14 | LOW | `crates/mobile-ffi/src/network/chat.rs:1341-1449` | The app's round has no overall time bound: one fresh connection per contact awaiting a session, each with its own limits |
| AS-15 | LOW | `crates/mobile-ffi/src/network/chat.rs:1820` | The relay decides the order of received texts in the history, with no sign to the user |
| AS-16 | LOW | `.github/workflows/android-ci.yml:20-24` | Android CI build steps run with a `pull-requests: write` token left in `.git/config` |
| AS-17 | LOW | `.github/actions/uniffi-android-bridge/action.yml:129-132` | The UniFFI bindgen helper's transitive dependencies are resolved fresh on every run and partly never audited |
| AS-18 | LOW | `arcium-psi/programs/arcium-psi/Cargo.toml:19`, `:24` | The `arcium-psi` workspace has no tracked lockfile, caret requirements and no advisory scan |
| AS-19 | LOW | `android/gradle/wrapper/gradle-wrapper.properties` | No checksum or validation for the Gradle wrapper, its distribution or Gradle dependencies |
| AS-20 | LOW | `.devcontainer/setup.sh:19`, `:29`, `:40-45` | The devcontainer setup runs downloads without checksums and falls back to unpinned tool versions |
| AS-21 | LOW | `.github/scripts/check_action_pins.py:65-79` | The action-pin check accepts any 40-hex SHA, including a commit that exists only in a fork |
| AS-22 | INFO | `crates/relay/src/tls.rs:49` | Relay TLS uses X25519 only; the spec does not state that relay metadata is open to "record now, decrypt later" |
| AS-23 | INFO | `crates/relay/src/protocol.rs:429-430` | The client reserves memory from the relay's item count before checking it (a few MiB at most) |
| AS-24 | INFO | `crates/mobile-ffi/src/network/tor.rs:45-49` | A relay host named exactly `onion` goes through Tor as an exit stream, not an onion service |
| AS-25 | INFO | `docs/NET-MESSAGING.md:667-669` | §3a does not state Tor's end-to-end timing-correlation limit |
| AS-26 | INFO | `crates/mobile-ffi/src/lib.rs:430-434`, `:505-506` | The exported `establish_session_initiator` does not check that the handle and the bundle name the same contact |
| AS-27 | INFO | `.github/workflows/android-native-bridge.yml:8-22` | A change to the bridge action alone does not run the two-ABI packaging check |
| AS-28 | INFO | `.github/workflows/arcium-ci.yml:158-162`, `android-ci.yml:60-62` | Two test steps would pass with zero tests; one test script is never run |
| — | known (R-43) | `crates/relay/src/server.rs:815-831` | The relay's bundle store has no cap and no expiry: re-confirmed, tracker row accurate |

AS-1 to AS-13 are detailed in section 3. AS-14 to AS-28 come from the third
wave (relay client and Tor route, remaining messaging code, CI and supply
chain) and are detailed in section 6.

## 3. Findings

### AS-1 (MEDIUM) — one client fills the relay-wide envelope cap; it stays full past the TTL

- **Where:** `crates/relay/src/server.rs:874-879` (the FULL check), `:855-858`
  (expiry runs only for the mailbox being written), defaults at `:119-139`.
- **Claim:** a client that authenticates with keys it generated itself can fill
  `max_total_bytes` (1 GiB by default) with about 16,384 SENDs of 64 KiB spread
  over at least four recipient keys; after that every other user's SEND is
  refused with FULL, and because expired envelopes are removed only when that
  same mailbox is written or fetched again, the cap stays full after the 7-day
  TTL.
- **Trace:** AUTH accepts any X25519 key that is not low-order
  (`crates/relay/src/auth.rs:105-122`); the relay's auth key comes from the
  connection string every user enters. `Session::screen` checks only that the
  envelope's sender is the authenticated key, not the recipient
  (`server.rs:717-722`). `expire` is called from SEND to that recipient
  (`:857`) and from `fetch_after` for it (`:783-784`); the accept loop
  (`:485-530`) runs no cleanup. Recipient keys nobody owns are never fetched.
- **Preconditions:** the connection string (V2) or nothing (V1); about 1 GiB of
  upload.
- **Effect:** relay-wide loss of delivery until an operator restart (without
  `--db`, or with `--db` after the TTL, `crates/relay/src/disk.rs:192-196`).
  Senders keep and retransmit their texts. Availability only.
- **Why MEDIUM:** DoS resistance is a stated non-goal (`docs/NET-MESSAGING.md`,
  "No relay availability or denial-of-service resistance is claimed";
  `docs/RELAY-DEPLOY.md`, no rate limit beyond the caps), but the 7-day
  retention the specification states (`docs/NET-MESSAGING.md:410-411`) is not
  provided once the cap is filled.
- **Checker:** confirmed; "several mailboxes" means at least four; refilling is
  possible because there is no rate limit.

### AS-2 (MEDIUM) — a crash inside `reset_session` sends texts already shown `NotDelivered`

- **Where:** `crates/mobile-ffi/src/network/chat.rs:1504-1523` (mark pass, one
  transaction per entry), `:1526` (crash point `{stage}_after_mark`),
  `:1527-1529` (abandon pass); `FLAG_RESTART` and the session removal are
  written later (`:1540-1549`, `:1215`); `crates/mobile-ffi/src/network/outbox.rs:174-183`.
- **Claim:** if the process dies after the mark pass and before the abandon
  pass, the next sync round's `publish_pending` transmits those texts on the
  session the contact still holds, because it skips only texts marked
  `Cancelled`; the contact can receive and acknowledge them, but this device
  keeps showing them `NotDelivered` for good, and the reset the user asked for
  has not happened.
- **Trace:** after a restart, `refresh` walks only open entries and
  `NotDelivered` is not open (`chat.rs:371-377`); `publish_pending`
  (`crates/mobile-ffi/src/network.rs:929`) abandons only texts
  `cancelled_text` reads as `Cancelled` (`chat.rs:1787-1798`); a receipt only
  acknowledges the outbox (`crates/mobile-ffi/src/network/inbox.rs:485-490`)
  and `advance_in` has no transition out of `NotDelivered` (`chat.rs:577-588`).
- **Contradicts:** the doc comment "Texts marked `NotDelivered` are not sent
  again" (`chat.rs:1176-1177`) and tracker row D-5 ("sent texts read
  NotDelivered and are not sent again"). The same window was closed for
  `Cancelled` (R-15; test `a_sender_killed_while_cancelling_never_sends_the_text`).
- **Preconditions:** process death in a window of a few milliseconds; at least
  one unacknowledged text on the session. On Android nothing repeats the reset
  automatically (the only caller is the user's tap, `ChatScreen.kt:170` →
  `ChatViewModel.kt:247-256`), while `MessengerService` runs a round every few
  seconds on screen (`MessengerService.kt:288`), so a round inside the window is
  the default path.
- **Effect:** delivery-status integrity; a manual "send again" duplicates the
  text at the contact. No key, plaintext or forgery.
- **Test gap:** `process_death_at_each_restart_step_repeats_safely`
  (`crates/mobile-ffi/src/tests/restart.rs:842-847`) resets again before any
  round. No test runs a round between `reset_after_mark` and a second reset.
- **Checker:** confirmed, rated MEDIUM (finder: LOW); the comment at
  `chat.rs:1202-1204` is only a comment, the writes are at `:1543-1548` and
  `:1215`; a crash in the middle of the mark pass can also leave only some
  entries marked. The same pattern for `resolve_after_mark` and
  `refusal_after_mark` is `INFERRED` and judged harmless there (the contact has
  already given that session up or never accepted it).

### AS-3 (MEDIUM) — a V2 relay on a V1-served database serves unauthenticated rows

- **Where:** `crates/relay/src/server.rs:451-472` (`mark_v2` unconditional when
  started with `--keys`, then `load`); `crates/relay/src/disk.rs:167-176`,
  `:191-245`.
- **Claim:** `arcium-relay --keys KEYS --db FILE`, where FILE was served before
  by `arcium-relay --db FILE` without `--keys`, starts with no error or warning,
  marks FILE as V2 and loads every unexpired envelope and every bundle the V1
  relay stored, so the V2 relay hands authenticated owners envelopes whose
  sender field was never checked and answers GET_BUNDLE with bundles anyone
  could write — while `crates/relay/src/protocol.rs:111-114` and
  `docs/RELAY-DEPLOY.md:120-122` say only the operator can plant an envelope
  naming another sender under V2.
- **What the phone does with it:** a planted bundle is refused unless both
  identity keys equal the pinned card (`crates/mobile-ffi/src/network.rs:542-547`)
  and its signed prekey verifies under the pinned key; a planted handshake
  becomes a session only if the contact's first message authenticates.
  Within the TTL the writer can wear down a contact's handshakes (the
  failed-first bound of 8), re-open the R-9 probe, use mailbox space, and until
  the owner's first PUT_BUNDLE on V2 make session starts fail with misleading
  notes or end the version-switch wait early (R-44 (b)). No plaintext, key or
  forgery.
- **Preconditions:** two option changes by the operator (V1 with `--db` on a
  reachable port, then `--keys` on the same file).
- **Docs:** the opposite direction is guarded and tested
  (`v2_tests.rs:496-510`, D-033); this direction is neither allowed nor
  forbidden anywhere.
- **Checker:** confirmed, MEDIUM at the low end; correction: a V1-served file
  is detectable (V1 writes a `next_seq` row and table rows,
  `disk.rs:263-267`), it is simply not checked.
- **Owner question:** is V1-to-V2 with the same database meant to work as a
  migration? If yes, the two documents above should say the V2 sender rule does
  not cover rows written before the switch.

### AS-4 (MEDIUM) — another app can crash the messenger through the launcher intent

- **Where:** `android/app/src/main/AndroidManifest.xml:23-31` (MainActivity,
  `exported="true"`, launcher); `MainActivity.kt:20-51` (the intent is never
  read or cleaned); `ui/navigation/AppNavigation.kt:36-37`, `:64-72`
  (`chat/{peer}`); `ui/chat/ChatViewModel.kt:126`
  (`checkNotNull(savedState.get<String>("peer")).hexToBytes()`);
  `ui/Hex.kt:6-9`.
- **Claim:** an app on the same phone, with no permission, starts MainActivity
  with the Navigation extras `android-support-nav:controller:deepLinkIds` and
  `…:deepLinkArgs`; the NavController opens `chat/{peer}` with the attacker's
  `peer`; a malformed or missing `peer` throws in the ViewModel constructor and
  the process dies, taking `BackgroundReceiveService` (same process,
  `START_NOT_STICKY`) with it until the user reopens the app. With a contact's
  real key it opens that chat and clears its unread mark (local only).
- **Evidence:** app side `SOURCE_VERIFIED`. That Navigation Compose 2.8.2
  (`android/gradle/libs.versions.toml:8`) handles these extras from an external
  intent on a new NavController is `INFERRED` from the library's published
  behaviour (its source is not in the repository); an instrumentation test that
  starts MainActivity with them would settle it.
- **Preconditions:** a malicious app installed; on Android 10 and later it must
  be in the foreground (minSdk 26: on 8 and 9 also from the background).
- **Checker:** confirmed, MEDIUM at the low end (finder: LOW); no data is
  exposed and nothing is sent.

### AS-5 (LOW) — V1 served on any address without `--keys`

- **Where:** `crates/relay/src/bin/arcium-relay.rs:87-90`; V1 handling
  `crates/relay/src/server.rs:600`, `:665-667`, `:815-833`, `:903-945`.
- **Claim:** without `--keys` the relay serves V1 (no TLS, no authentication;
  FETCH, DELETE, PUT_BUNDLE and SEND act on any key) on whatever `--listen`
  address it is given; only a startup line warns
  ("development only", `arcium-relay.rs:104`).
- **Guard that exists:** a database a V2 relay served is refused without
  `--keys` (`server.rs:457-461`). Release builds of the app accept only V2.
- **Owner question:** should V1 need an explicit flag (for example
  `--insecure-v1`) and the relay refuse to start with neither `--keys` nor that
  flag? Yes means the two Android CI workflows that start a V1 relay add the
  flag.

### AS-6 (LOW) — pre-AUTH frames of up to 1 MiB

- **Where:** `crates/relay/src/server.rs:659-665`; `crates/relay/src/protocol.rs:237-251`
  (`read_frame` allocates the announced length), `:351-386` (`Request::decode`).
- **Claim:** before AUTH a V2 connection reads frames up to `MAX_FRAME` and
  decodes any operation (copying SEND and PUT_BUNDLE bodies and DELETE lists);
  `Session::screen` refuses them only afterwards. Before AUTH the app sends only
  33-byte GET_BUNDLE and 65-byte AUTH frames.
- **Effect:** with a 60 s idle timeout per read, a trickling client holds about
  1 MiB per connection: up to 32 MiB per address and about 1 GiB at the
  default 1,024 connections. Bounded; no connection string needed.

### AS-7 (LOW) — mailbox-map entries never removed

- **Where:** `crates/relay/src/server.rs:856`.
- **Claim:** `s.mailboxes.entry(recipient).or_default()` runs before the
  duplicate and FULL checks, so every SEND to a new recipient key leaves an
  entry even when refused, and no code removes entries; memory grows with the
  number of distinct recipient keys. This contradicts the module doc
  (`server.rs:17-19`: a flood of SENDs to many keys "cannot exhaust its memory").
- **Limits:** empty mailboxes are not written to disk, so a restart clears them;
  on V2 the attacker needs AUTH (own keys); tens of millions of requests.

### AS-8 (LOW) — unauthenticated handshake sets a persistent warning

- **Where:** `crates/mobile-ffi/src/network/inbox.rs:79-80` (and `:274`);
  shown at `android/.../ui/chat/ChatScreen.kt:301-302`.
- **Claim:** an envelope naming a pinned contact as sender, carrying a
  handshake that `establish_session_responder` rejects with a non-transient
  error (for example a nonzero flag byte, `crates/mobile-ffi/src/handshake.rs:242`),
  sets that contact's stored `HANDSHAKE_REFUSED` flag with no authentication
  and before the per-contact refusal limit; the warning stays until a session
  with the contact exists, a reset, or the version-3 switch.
- **Who:** on V2 only the relay operator (SEND needs AUTH as the sender); on V1
  (debug builds) anyone. It applies only while no session or only a legacy
  unconfirmed one exists (`inbox.rs:31-60`), and does not block sending.
- **Contrast:** `FLAG_CONFLICT` is deliberately not set by a forgeable
  handshake (`chat.rs:47-58`).
- **Owner question:** should this warning appear for a handshake nothing has
  authenticated?

### AS-9 (INFO) — V2 database marker checked by equality

- **Where:** `crates/relay/src/disk.rs:167-176` (`mark_v2` overwrites any value
  with 2), `:179-186` (`is_v2` is `== Some(2)`), `:41` (schema 1);
  `crates/relay/src/server.rs:451-462`.
- **Claim:** a database whose marker holds any integer other than 2 is opened
  and served as V1 without `--keys`, and starting with `--keys` rewrites a
  higher marker to 2. Nothing writes another value today; a non-integer value
  fails closed. Becomes LOW if a future build writes another value under
  schema 1.
- **Open question U1** (older relay build without the marker opening a V2
  database): `INFERRED` possible in principle (persistence in PR #179 came
  before authentication in PR #180), but that build was the tip of `main` only
  briefly on 2026-11-14, no workflow publishes the relay, and the relay is not
  deployed (`docs/SECURITY-FINDINGS.md:1281`). The shallow clone does not hold
  that code: `NOT_VERIFIED`.

### AS-10 (INFO) — only `CoreException` is caught in Kotlin

- **Where:** `messaging/MessengerService.kt:263-267`, `:275-281`, `:286-289`;
  `ui/chat/ChatViewModel.kt:158-167`; no exception handler on
  `MainActivity`'s or `BackgroundReceiveService`'s scope; the release profile
  in `Cargo.toml:31-35` unwinds.
- **Claim:** a Rust panic reaches Kotlin as UniFFI's `InternalException`
  (UniFFI 0.28.3), which nothing catches, so the process dies; and
  `ChatViewModel.reload` makes several calls on one messenger object outside
  `messenger()`'s lock, so a relay change by the user during a reload can make
  the next call throw `IllegalStateException` (object already closed) and crash.
- **Limits:** no panic reachable from mailbox content was found;
  `sync_conversations` returns its errors in a report.

### AS-11 (INFO) — MXE key fetched without pinning (test harness)

- **Where:** `arcium-psi/tests/src/localnet/psi.localnet.ts:462-472`, used at
  `:276-278`.
- **Claim:** the only code that fetches the MXE encryption key takes whatever
  the RPC returns. Localnet test code only; a production client built the same
  way would let a malicious RPC read the contact hashes it encrypts. How the
  real client obtains the key is not designed yet.

### AS-12 (INFO) — PSI packing width

- **Where:** `crates/core-crypto/src/rescue.rs:44-47`.
- **Claim:** `psi_pack_contact` takes a 32-byte SHA-256 hash, while the
  circuit compares u64 values and the project rule is the u64 contact hash.
  Moot while the function is the M-3 stub (no caller); fix with the stub.

### AS-13 (INFO) — checkpoint refusal reported as an authentication failure

- **Where:** `crates/mobile-ffi/src/messaging_api.rs:47-50`.
- **Claim:** `Checkpoint` and `GenerationExhausted` map to `CoreError::Crypto`,
  as an AEAD failure does, so a message that authenticates but whose new state
  `check_state` refuses (`nr > MAX_RESUMABLE_NR`) is deleted as undecryptable.
  This is the documented design (`crates/core-crypto/src/ratchet/checkpoint.rs:94-99`);
  reaching it needs a peer that stays about 2^32 positions in one chain while
  ignoring every receipt. Nothing persists, `nr` cannot wrap, and the next DH
  step recovers. Recorded only because the two cases cannot be told apart.

## 4. Questions for the Owner

1. AS-5: should relay V1 need an explicit flag?
2. AS-8: should the "could not be accepted" warning appear for an
   unauthenticated handshake?
3. AS-3: is V1-to-V2 on the same database meant to be a migration?
4. AS-15: should the history order texts by the sender's chain counter, or
   should `docs/NET-MESSAGING.md` §8 say that the relay decides the order?

## 5. Checked, nothing new found

- **Downgrade:** exactly one handshake version and suite is accepted
  (`crates/mobile-ffi/src/handshake.rs:84-90`); the relay's HELLO version is
  strict (`crates/relay/src/protocol.rs:461-469`); a V2 connection string is
  never tried as V1. The version-3 switch is crash-safe (retire transactions
  require the marker absent; the marker is written last).
- **Replays and old messages:** duplicates are caught by message id inside the
  commit; old handshakes name a consumed one-time prekey and are refused; a
  late copy of the accepted handshake is suppressed (`hsacc:`); refusals act
  only on our own unconfirmed session and its handshake hash. Receipts mark a
  text `Delivered` only from an authenticated in-ratchet receipt.
- **PQ rekey:** offers, answers and pending secrets are guarded against
  out-of-order, duplicated and replayed steps; the decrypt snapshot is restored
  on every error path; no production path holds a raw ratchet outside the
  durable layer.
- **Crash recovery:** commit-of-unknown-outcome is treated as "maybe
  committed"; no second ciphertext for one logical message and no second live
  ratchet copy was found; a one-time prekey is consumed once.
- **Tor:** the relay address alone picks the route; there is no fallback from
  Tor to a direct connection; after a failed start connections fail for 60 s.
- **Android:** only the launcher activity is exported; `allowBackup=false`
  with extraction rules; no `Log.*` in `main`; no private key crosses into
  Kotlin; Keystore failure blocks start-up instead of regenerating; no
  `unsafe` in production Rust.
- **Contact cards:** exact-length decoding in Kotlin and Rust; a pinned card is
  never replaced; low-order X25519 keys and the user's own card are refused.
- **E.164 and contact hash:** no input was found on which Rust
  `normalize_e164` and TS `normalizeE164` disagree (full-width plus,
  Arabic-Indic digits, en dash, zero-width characters, trailing newline, "++",
  a 16th digit); both hash the same bytes the same way.
- **Q1** (`record_beside` refuses a late copy of a handshake this device once
  accepted, after a reset): harmless and consistent with
  `docs/NET-MESSAGING.md` §6 and S2-B2 §4c (`INFERRED`).

## 6. Third wave: relay client and Tor route, remaining messaging code, CI

Three more area reviews (the phone's relay client and the Tor route; the
remaining messaging code: wire formats, history, prekeys, X3DH, version floor;
CI, build and supply chain) ran after the first two waves. Their candidates
went through the same independent check; all fifteen below were confirmed.
Where the checker's rating differs from the finder's, the checker's is used.

### AS-14 (LOW) — the app's round has no overall time bound

- **Where:** `crates/mobile-ffi/src/network/chat.rs:1299-1305`
  (`sync_conversations`), `:1341-1449` (the round: `sync()` at `:1352` and
  `:1443`, per-contact start at `:1405-1408`, error recorded and loop continues
  at `:1434`), `:1982-1984`, `:2001` (switch-wait bundle fetch);
  `crates/mobile-ffi/src/network.rs:537-541` (`start_session`: a fresh
  connection and GET_BUNDLE), `:922` (the round budget, `Budget::new`,
  exists only inside `sync_round`).
- **Claim:** besides its two bounded `sync()` calls, one round opens a fresh
  connection for each contact that has queued texts and no session (and for each
  contact in the version-3 switch wait without a sighting yet), each bounded only
  by its own limits: about 70 s direct (connect, TLS and HELLO 30 s, GET_BUNDLE
  30 s; `crates/relay/src/client.rs:221-227`, `:282-289`, `:318`) and about
  150 s over Tor (`crates/mobile-ffi/src/network/tor.rs:31`, `:35`, `:247`).
  A relay that answers slowly makes the round last about N times that for N
  such contacts. `PeerBundleUnavailable` (a contact not yet on the relay) only
  sets a note (`chat.rs:1418-1422`) and is retried every round.
- **Contradicts:** `docs/NET-MESSAGING.md:1136-1137` ("a relay that trickles
  bytes cannot hold a round open"); `:160` calls `sync_conversations` the app's
  round.
- **Who:** the relay operator; on the direct path also an on-path party that
  slows the genuine bytes. Delay only: that party can refuse service anyway. The
  blocked loop also delays work queued between rounds (deleting a contact,
  cancelling a text; `MessengerService.kt:170-171`), and the Kotlin caller adds
  no timeout (`:286-289`).
- **Timings:** `INFERRED` (not run).

### AS-15 (LOW) — the relay decides the order of texts in the history

- **Where:** `crates/mobile-ffi/src/network/wire.rs:31`, `:382` (a TEXT payload
  is type, length and content: no sender sequence or time);
  `crates/mobile-ffi/src/network/mailbox.rs:78-90` (handled in relay order);
  `crates/core-protocol/src/messaging.rs:862` and
  `crates/mobile-ffi/src/network/inbox.rs:442-449` (pending texts in acceptance
  order); `crates/mobile-ffi/src/network/chat.rs:1820`, `:1825`
  (`record_incoming`: next sequence number, local clock), `:1652` (history
  sorted by that number).
- **Claim:** if a relay serves two texts of one sending chain in swapped order,
  both are accepted (skipped keys) and the history stores and shows them in the
  swapped order, with no sign. Each text is still authentic. The authenticated
  ratchet header carries the chain counter, but nothing uses it for order.
- **Who:** the operator of a V2 relay; on V1 (debug builds) anyone who reaches
  it.
- **Documentation:** `docs/RELAY-DEPLOY.md:124-126` says the operator can
  reorder envelopes; neither it nor `docs/NET-MESSAGING.md` §8 says that the
  history then shows the relay's order. The reordering test sorts before
  comparing (`replayed_reordered_and_malformed_envelopes_advance_nothing_wrongly`,
  `crates/mobile-ffi/src/tests/network.rs:262-300`), so it does not
  check order.
- **Ratings:** finder INFO, checker LOW.

### AS-16 (LOW) — Android CI build steps hold a `pull-requests: write` token

- **Where:** `.github/workflows/android-ci.yml:20-22` (job permissions), `:24`
  (checkout with default credential persistence), `:50-51`, `:62`, `:67`, `:76`
  (Rust, UniFFI and Gradle builds in the same job); only `:93-112` (the PR
  comment) needs the write scope.
- **Claim:** on push to `main`, `workflow_dispatch` and same-repository pull
  requests, every build step (crates' `build.rs`, Gradle plugins and
  dependencies, the bindgen helper of AS-17) runs in a job whose token has
  `pull-requests: write`, and checkout leaves that token in `.git/config`
  (`INFERRED` from the checkout action's default).
- **Attacker:** a compromised crate, Gradle plugin or Maven dependency. The
  token cannot push (`contents: read`); fork pull requests get a read-only
  token (`INFERRED`, platform behaviour).
- **Impact:** comment on, label or edit pull requests; whether it could approve
  depends on a repository setting that was not checked.
- **Tracker:** not recorded (F-5 mentions `persist-credentials` only for
  `monthly-backup.yml`).

### AS-17 (LOW) — the UniFFI bindgen helper's transitive graph is resolved fresh on every run

- **Where:** `.github/actions/uniffi-android-bridge/action.yml:101-107`, `:126`
  (direct `uniffi` pinned exactly from the root `Cargo.lock`), `:129`
  (`cargo generate-lockfile`), `:130-132` (`cargo install --locked` against
  that fresh lockfile), `:155` (the generated Kotlin, compiled into the APK via
  `android/app/build.gradle.kts:58`), `:198-209` (its target directory cached on
  push to `main`); same pattern at
  `.github/workflows/native-artifact-baseline.yml:103-111`.
- **Claim:** `--locked` against a lockfile generated in the same run pins only
  the direct dependency; every transitive crate floats to its newest compatible
  release, and its build or macro code runs in CI and shapes the Kotlin in the
  APK. The root `cargo audit` covers some of these crates only at the root's
  versions; crates only the helper brings in (for example `clap`) are never
  audited.
- **Checker's corrections:** the direct pin is exact; the baseline workflow
  records the helper lockfile's hash (a record, not a pin).
- **Tracker:** A-3.7 records the scratch crate as deliberate; the fresh
  transitive resolution and the audit gap are not recorded.

### AS-18 (LOW) — the `arcium-psi` workspace is not locked or audited

- **Where:** `.gitignore:5-6` (only `/Cargo.lock` is tracked);
  `arcium-psi/encrypted-ixs/Cargo.toml:7`,
  `arcium-psi/programs/arcium-psi/Cargo.toml:19`, `:24` (`"0.10.4"`, read by
  Cargo as `>=0.10.4, <0.11`; only `anchor-lang` is exact at `:18`);
  `.github/workflows/arcium-ci.yml:263`, `:272` (`cargo test` without
  `--locked`), `:130` (audit reads the root lockfile only).
- **Claim:** every CI build of the program and circuit, and the home deploy
  build, resolves the newest 0.10.x Arcium crates and their Solana/Anchor graph
  at build time, and no advisory scan covers that graph. The versions in
  `CLAUDE.md` «Версии» are not enforced by these manifests.
- **Guard that exists:** the circuit-hash checks (`arcium-ci.yml:221-254`) fail
  if a new `arcis` changes the compiled circuit; nothing catches drift in the
  program's other dependencies. Whether the `arcium` CLI (`:209`, `:351-352`)
  locks internally is not visible here.
- **Tracker:** A-3.7 notes the ignored lockfile as a scope limit, not as a
  finding.

### AS-19 (LOW) — the Gradle wrapper and Gradle dependencies are not verified

- **Where:** `android/gradle/wrapper/gradle-wrapper.properties` (no
  `distributionSha256Sum`; `validateDistributionUrl=true` checks the URL only);
  no wrapper-validation step in any workflow; no `verification-metadata` and no
  dependency locking; `./gradlew` runs in `android-ci.yml:62,67,76`,
  `android-build-baseline.yml:43`, `android-instrumentation.yml:73,119`,
  `android-native-bridge.yml:61`, `android-two-device-e2e.yml:72`.
- **Claim:** a replaced `gradle-wrapper.jar` (a binary that a diff review cannot
  read), Gradle distribution or Maven artifact runs in every Android job and on
  developers' machines, and nothing compares it with a known hash. Whether the
  tracked jar matches Gradle's published one is `NOT_VERIFIED` (no network).
- **Tracker:** F-5 and A-3.7 say the Gradle graph is not pinned; the wrapper
  checksum and jar validation are not mentioned.

### AS-20 (LOW) — the devcontainer setup runs unverified, partly unpinned downloads

- **Where:** `.devcontainer/devcontainer.json:15` (`postCreateCommand`);
  `.devcontainer/setup.sh:19` (`sh -c "$(curl …)"`), `:40-43` (binary
  downloaded without a checksum), `:29` (`cargo install avm` with no version,
  falling back to an install without `--locked`), `:44-45` (falls back from
  `arcium@0.10.4` to an unpinned `arcup install arcium`); features referenced by
  major tag (`devcontainer.json:6`, `:10`).
- **Claim:** creating the devcontainer runs code from two download hosts and
  crates.io with no checksum and, for `avm` and `arcium`, with no enforced
  version; the `:44-45` fallback contradicts `CLAUDE.md` «Версии».
- **Limits:** needs a developer to open the devcontainer plus an upstream or
  network compromise. `npm install` (`:50`) follows the tracked
  `package-lock.json` when it matches, and `cargo fetch` (`:54`) builds nothing,
  so those two lines add little.
- **Tracker:** not recorded.

### AS-21 (LOW) — the action-pin check checks the form of a pin only

- **Where:** `.github/scripts/check_action_pins.py:34`, `:65-79`.
- **Claim:** any lowercase 40-hex SHA with a `# vX.Y.Z` comment passes; nothing
  ties the SHA to the action's repository or to the tag named in the comment.
  GitHub resolves `owner/repo@<sha>` also for a commit that exists only in a
  fork (the published "impostor commit" class, `INFERRED` platform behaviour),
  so a workflow edit that swaps a pin for fork code under the upstream name
  passes the `action-pins` job. It needs a malicious change to pass review.
- **Ratings:** finder INFO, checker LOW.
- **Tracker:** F-5 does not mention fork commits.

### AS-22 (INFO) — relay TLS has no post-quantum key exchange; the spec does not state the consequence

- **Where:** `crates/relay/src/tls.rs:49` (`kx_groups = vec![X25519]`; the
  client uses the same provider, `:90`); `docs/NET-MESSAGING.md:141-142`
  states "X25519 only"; `:177` says V2 keeps the network from seeing keys and
  envelopes, without qualification.
- **Claim:** the published "record now, decrypt later" class applies to relay
  metadata: someone who records a direct V2 session today and can later break
  X25519 learns who connects, sends and fetches, and to whom. Message contents
  keep their end-to-end layers. Identity public keys are public anyway
  (GET_BUNDLE needs no AUTH). `docs/PQ-HANDSHAKE-V2-DESIGN.md:46` already says
  version 2 provides nothing about metadata. Closing it needs a TLS provider
  with a hybrid group, not only a list change (`INFERRED` from rustls 0.23.46).
- **Ratings:** finder LOW, checker INFO.

### AS-23 (INFO) — the client sizes a vector from the relay's item count before checking it

- **Where:** `crates/relay/src/protocol.rs:429-430` (`Vec::with_capacity(n)`,
  `n` a u16 from the relay); the `MAX_FETCH` check comes after decoding
  (`crates/mobile-ffi/src/network/mailbox.rs:79`).
- **Claim:** a 3-byte answer can make the phone reserve about 2 MiB before the
  decode fails; a full frame peaks at a few MiB. Transient and bounded; it
  breaks only the letter of the checklist rule against allocating from an
  attacker's length. On V2 only the pinned relay can do it.

### AS-24 (INFO) — a relay host named exactly `onion` goes through Tor as an exit stream

- **Where:** `crates/mobile-ffi/src/network/tor.rs:45-49` (test `:292`),
  Kotlin `RelayRules.kt:71-73`; `crates/relay/src/address.rs:158-168`;
  `crates/core-transport/src/connector.rs:74-78`.
- **Claim:** the bare name `onion` counts as an onion address for the app and is
  sent through Tor, but arti (`INFERRED`: it needs the ".onion" suffix) opens an
  exit stream to the hostname "onion", which most likely fails to resolve.
  Nothing goes direct and no onion name leaks; the pinned TLS key blocks
  impersonation. §3a speaks of `*.onion` (`docs/NET-MESSAGING.md:604`).

### AS-25 (INFO) — §3a does not state Tor's end-to-end correlation limit

- **Where:** `docs/NET-MESSAGING.md:597-600`, `:667-669`; §8 `:1188-1192`.
- **Claim:** "the relay does not learn this device's IP" holds against each
  party alone. Someone who sees both the device's side and the relay can link
  them by timing (a known Tor limit, not a code bug). The app's rounds follow a
  rhythm without jitter (4 s on screen, `BACKGROUND_IDLE_DELAY_MS` 30 s in the
  background, `BackgroundRules.kt:54-58`; `MessengerService.kt:245-254`,
  `:312-313`), which helps linking over time. §8 says timing is not hidden from
  the relay, but neither place states the correlation limit; the tracker has no
  entry for it.

### AS-26 (INFO) — `establish_session_initiator` does not tie the handle to the bundle

- **Where:** `crates/mobile-ffi/src/lib.rs:430-434` (card looked up from the
  bundle's own identity), `:505-506` (session stored under the caller's
  `session_id`); `crates/core-protocol/src/messaging.rs:156-158` (refuses only
  a handle already taken).
- **Claim:** a caller passing contact A's free handle with contact B's bundle
  gets B's session under A's handle. The exported API does not check that
  `session_id` and the bundle name the same contact.
- **Limits (checker):** the network path checks the fetched bundle against A's
  pinned card (`crates/mobile-ffi/src/network.rs:542-545`,
  `crates/mobile-ffi/src/network/chat.rs:1987`); the only Kotlin callers are a
  pass-through (`ArciumCore.kt:120-121`) and `MessageRepository.kt:156`, which
  checks first (`:155`, `:261-271`) and is not on the app's messaging path
  (`:91-101`, tracker R-7). Not reachable remotely; no production caller passes
  mismatched arguments.

### AS-27 (INFO) — a change to the bridge action alone skips the two-ABI check

- **Where:** the `paths` filter of `.github/workflows/android-native-bridge.yml:8-22`
  lacks `.github/actions/uniffi-android-bridge/**` (present in
  `android-instrumentation.yml:31,40` and `android-two-device-e2e.yml:26,35`);
  the two-ABI assertions are at `android-native-bridge.yml:47-54`, `:63-83`.
- **Claim:** a change limited to the action (for example dropping `arm64-v8a`
  from `ABI_TARGETS`, `action.yml:62-65`) does not run those assertions; the
  emulator workflows that do run use x86_64 only, and the action's own `test -s`
  (`action.yml:189`) checks only the listed ABIs. The next `crates/**` change or
  a manual run catches it. Already stated in
  `.claude/skills/engineering-code-review/references/delivery-checklist.md:74-76`.

### AS-28 (INFO) — two test steps pass with zero tests; one test script never runs

- **Where:** `.github/workflows/arcium-ci.yml:158-162` (`ts-crypto`) and
  `.github/workflows/android-ci.yml:60-62` (`testDebugUnitTest`) have no "tests
  actually ran" check, unlike `qc-unit` (`arcium-ci.yml:184`), the circuit and
  borsh tests (`:264`, `:274`) and `arcium-test` (`:371-378`);
  `.github/scripts/test_sdk_license_steps.py` is invoked by no workflow.
- **Claim:** if every test in those two steps were skipped or not found, they
  would still pass (mocha without `--fail-zero` and Gradle 8.9 do not fail on
  zero tests, `INFERRED`). Today `arcium-psi/tests/src/crypto.test.ts` has
  18 `it(` call sites and no `.skip`.

### Third wave: checked, nothing new found

- **Phone's relay client and Tor:** one connection site picks the route by the
  address alone; an onion address goes only through Tor, fails closed and
  never falls back to a direct connection; the only DNS lookup is the known
  R-4. The TLS pin is checked in constant time on the raw Ed25519 key, TLS 1.3
  only, no resumption, early data or SNI. A malformed V2 connection string
  never falls back to V1. Every read, write and flush has a deadline; no panic
  was found in response decoding.
- **Messaging code:** envelope and payload decoders accept exact lengths and
  zero fill only (`PAYLOAD_V1` and the unchecked payload length are known,
  R-31); no payload of one conversation acts on another; history entries are
  not duplicated, and `Delivered` is set only from the entry's own acknowledged
  send record. The signed prekey is verified under the pinned card's key before
  any DH; all four DH outputs are checked for low order in both roles. Known
  items re-confirmed: H-7, R-31, R-44, R-47, and the failed-first bound.
- **CI:** no workflow uses `pull_request_target`, `workflow_run`,
  `issue_comment` or `repository_dispatch`, and none references `secrets.*`;
  the only `github.event*` interpolation is `github.event_name` in an artifact
  name (`arcium-ci.yml:402`); all 36 external `uses:` lines are pinned to a
  40-hex SHA; the root `Cargo.lock` (539 packages) and
  `arcium-psi/tests/package-lock.json` (176) take every package from crates.io
  or registry.npmjs.org with a checksum; caches on `main` are saved only from
  pushes to `main`.

## 7. Coverage and what was not covered

Read across the stages and reviews: the relay server and client, the
phone's network layer (inbox, outbox, mailbox, far skips, refusals, rekey,
Tor route), the durable core (`core-protocol`, `core-storage`), the
ratchet, PQ rekey and checkpoints, responder and prekeys, the upgrade switch
and version floor, the Android app's Kotlin sources and manifests, the
UniFFI surface, the Arcium PSI program, circuit and TS client, and the CI
and build configuration.

Not covered, or covered only in part:

- Anything at runtime: no test, fuzzer or device run. Power cuts (as opposed to
  process death) and real Tor networks are not covered.
- Library internals not in the repository: arti, androidx Navigation,
  arcium-anchor and `@arcium-hq/client`, rustls.
- The generated UniFFI Kotlin bindings (built in CI) and the merged Android
  manifest.
- Old relay builds before `d6b93cf` (shallow clone).
- Tests were read only where a finding cites them.
- GitHub settings (required checks, approval of fork workflows, whether
  Actions may approve pull requests), the code of the pinned third-party
  actions, what `setup-arcium` downloads, and the contents of the binary
  `gradle-wrapper.jar`: no network access.
- `docs/PQ-HANDSHAKE-V2-DESIGN.md` and the rest of `docs/NET-MESSAGING.md`
  were read only in the sections the findings cite.
