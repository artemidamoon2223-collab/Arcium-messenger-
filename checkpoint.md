# Checkpoint — Arcium Messenger

> **Snapshot, not authority.** True only as of `Updated`; it never authorizes
> an action. Verify each line against its source before acting; the source
> wins. Public repository — no secrets. Replace wholesale; git keeps history.

Updated: 2026-12-23 UTC (after D-502), by session 1.36 (013Fd9vybZMSfwh1eNGhyBfg); open PRs: #401 (draft, C-2, waits for the Owner's Р112 and then «Мерж 401»); #399, #400 (drafts of session 1.36, D-502; #399 waits for «Мерж 399»)

## Read first
The session hook shows only the first 8,000 bytes of this file and almost nothing of `decisions.md`. The handoff from Arcium 1 (roles, how a change travels, the Arcium 2 review recipe, platform facts, open items) is entry **D-165**, with the Owner's order in D-166 and corrections in D-167 and D-168 (the later entry wins). Read all four in full before any work:
`git fetch origin continuity && git show origin/continuity:decisions.md | sed -n '/^D-165 /,$p'`
Keep this file under about 7,000 bytes.

## How to write to the Owner (D-086)
OWNER RULE (D-282, latest, wins over the header below): first one line: what to type; then 2–3 short sentences in plain words, no terms, no commit numbers; details only when asked.
Russian, plain words, result first, one step at a time. Answer rules (D-178, D-179): header «Твой шаг / Проверено / Сомнение», 2 minutes to read, «Что я опустил:», sparring before final plans; a simple question gets one line.

## Resume procedure
1. Read this file and D-165 to D-168 (command above); older entries of `decisions.md` when a line here cites them.
2. Re-verify the main SHA and the open PRs on GitHub. On any mismatch, this file is stale.
3. Act only on the Owner's current instruction. AGENT and PROPOSAL records are not Owner decisions.
4. To update: append to `decisions.md`, replace this file, commit only these two files, push normally (never force) (`repo-change-protocol` §10). Next entry: D-503.
5. At the start, `git fetch origin main` and compare `git rev-parse HEAD` with `origin/main`. If they differ, now or later, read CLAUDE.md and the skills from `origin/main`, not from the working tree.

## Baseline (re-verify)
- `main` = `c97a489421c8ba29f1f9a13560de9ceabc5bf1d1` (merge of PR #398, D-500; earlier merges: `decisions.md`)
- reliability-system (private) `main` = `70c287e`: Reliability System V1.2-review with the Owner's baseline (D-143).

## Open now
- Session 1.36 (D-502, «Р110 а»): #399 relay limits, rung 3, green, waits for «Мерж 399». Then update #400 (session handle, rung 4) with `main`, wait for CI, create its Arcium 2 chat (D-165 §4); merge only after the review and on «Мерж 400».
- Session 1.35 (D-487..D-501): whole-code analysis done; the report is with the Owner, not in this repository. FA-1 (#395), E-1 and E-2 (#396), C-1 (#397), E-3 (#398) fixed and merged. C-2: draft #401, question Р112 open. Other findings, and tracker rows, only on the Owner's word.
- Arcium 2 spend counter (D-495, D-496): not being fixed, the sum does not matter to the Owner; the plan is in D-495. It restarts at $0 in each review chat, so the monthly cap does not work across chats (December: about $68).
- Task 1.34 (D-484..D-486, «Р104 а» step 2 of 3): done, #394 merged. Step 3 on the Owner's word. Stale 7-day wording in `prekeys.rs` and NET-MESSAGING Retention: fix only on the Owner's word.
- Tasks 1.30–1.33 (D-473..D-483): done, #390–#393 merged; proposals and leftovers in those PRs and D-476, on the Owner's word.
- Arcium 1.27 (D-463, D-466): #386 merged. Owner to decide on a fix task: first message kept below a raised floor, wrong "newer version" note (unreachable today).
- Handshake model code alignment (D-459..D-465): done; #380–#385 and #387 merged. Not built, by the Owner's order: joint handshake+rekey model, rekey model going on after RPlain (estimates in #385).
- Arcium 1.25 (D-454..D-458): #373, #374, #376–#379 merged. Owner question Р100 open (needed before the PSI fix code). On the Owner's word: skill reference `bridge-topology.md` step 3; `cache: gradle`; the 8.14.x wrapper jar. Test-only branches `…-azj4bm-r7*-mut*`, `-r72-probe` (D-456): never merge.
- Arcium 1.24, 1.23 (D-448..D-453): #362–#372 merged. Owner options: relay memory row per envelope; R-67 first start; R-58 tracker note; delete `…-r57-mutA/B/C` branches.
- PSI fix design merged (#340, D-417; `docs/PSI-QUERY-INTEGRITY-DESIGN.md`, revised in #379); tracker R-82, R-83 (#341). Fix code: rung 4, Arcium 2, only on the Owner's word; not started.
- F-4: no PSI deploy anywhere, devnet included (D-410, #342).
- Optional on the Owner's word: crosswise design, receiver banner text (D-432..D-440).
- Later on the Owner's word (D-385..D-406): N-1 code fix, S-3 with release preparation, then the code of Р74 б by the merged design (rung 4, Arcium 2).
- «Законы и выпуск» and «Р67» deferred by the Owner until the main work is done (D-320).
- For the Owner, any time: archive the Arcium 2 chats of #321 and #349 (ids in D-358; next review chat: effort "high", D-343); delete merged branches.
- PQ decisions «К1 а»–«К4 а» (D-259). Each handshake code PR: rung 4, Arcium 2, the Owner's merge word.
- After that, «Р52 а» (D-258): "laws and release" section (D-285; plan page https://claude.ai/artifact/GA9R6UHQoTRzHNJtek4cYq); stage B anti-spam research against the code, read-only; home phone test options with prices.
- Owner decisions (D-258): text only, no pictures or attachments; emoji as plain characters, reactions later. Plan items, rung 4, not started: "delete for everyone", disappearing messages; blocking and complaints (stages B, C).
- Branch deletes are the Owner's, on github.com (proxy 403, D-219).
- Working scheme (D-172, accepted D-173, page https://claude.ai/artifact/JzLLzbnkCuVN13PYVi9nVD). Board https://claude.ai/artifact/WRCc8usLjLaR8urG9z8TAV, New York time (D-181): republish whenever this file changes. Duet on request only, no GitHub (D-176, D-177). Review chats have no add_repo tool (D-184).
- Tor 4.1 done in code (D-189..D-195). Stage 2 (app on the phone) when the Owner is home (D-188; APK by `workflow_dispatch` of `android-ci.yml`, D-222; no relay, D-187). Open: push test; server and computer.

## Standing rule
Models: `CLAUDE.md` «Режим работы» on `main` is the rule (since D-319): only the Owner switches a session or child session to Fable; subagents on a model no dearer than Opus, named explicitly; Fable for a subagent only on a hard task.

## Waiting for the Owner
- Production relay hosting: the Owner is renting a server (D-026); the code is merged (D-035); deploy with `docs/RELAY-DEPLOY.md`.
- Publishing the PSI circuit file before any deploy (R-19, `docs/HOME-DEPLOY.md` Step 1b). Release-signing key.
- R-18 (b) StrongBox / Keystore flags: needs a phone test.
- Reliability plan (D-080): only step 3.2 is left (phone power-loss test).
- A choice in #257 to revisit before a release (D-095): a directory that cannot be synced blocks first start.
- R-9 keep/delete change deferred by the Owner (reconsider with the relay deployment).

## Next work (from D-036, updated since; not a fresh Owner order)
1. Relay on the Owner's server (`docs/RELAY-DEPLOY.md`): needs the server.
2. Two phones through that relay, incl. background receive: needs phones.
3. Release build and signing: needs the Owner's decision on the key.
4. Phone checks: R-18 (b), H-8, F-9; memory and time of #200 and #205 on a phone; far-skip cost (#209) on a phone; Tor on the phone.
5. Protocol residuals: R-9 (operator, V1, a sender counting its own messages, the far-wait write timing); R-14/R-20 (over 100,000, the delete after an accept, the device clock).
6. Tor (F-15): 4.1 done in code → devnet (publish the circuit first) → PSI in the app.

## Needs devices
Two phones with a local relay; Pixel instrumentation; APK and `.so` signature check; H-8 on a release build; F-9 on a phone; devnet deploy at home (`docs/HOME-DEPLOY.md`).
