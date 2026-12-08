# Checkpoint — Arcium Messenger

> **Snapshot, not authority.** True only as of `Updated`; it never authorizes
> an action. Verify each line against its source before acting; the source
> wins. Public repository — no secrets. Replace wholesale; git keeps history.

Updated: 2026-12-07 UTC (after D-274), by the Builder chat "Arcium 1.3" (013Fd9w1uC3nB3Ve4XckeGeS), successor of "Arcium 1.1" (013Fd9vynW9zatywT2BMTB1h; D-258) and "Arcium 1" (013Fd9w25yw1w75yseYxbKXy; D-165)

## Read first
The session hook shows only the first 8,000 bytes of this file and almost nothing of `decisions.md`. The handoff from Arcium 1 (roles, how a change travels, the Arcium 2 review recipe, platform facts, open items) is entry **D-165**, with the Owner's order in D-166 and corrections in D-167 and D-168 (the later entry wins). Read all four in full before any work:
`git fetch origin continuity && git show origin/continuity:decisions.md | sed -n '/^D-165 /,$p'`
Keep this file under about 7,000 bytes.

## How to write to the Owner (D-086)
Russian, plain words, result first, one step at a time. Since D-178: the Owner's eight answer rules (answer or step first, 2 minutes to read, "Что я опустил:", sparring before final plans); an adapted paste-in text was given (D-179): header "Твой шаг / Проверено / Сомнение" instead of the closing next-step line. The Owner's step and exact text go in the header, not at the end; a simple question gets a one-line answer.

## Resume procedure
1. Read this file and D-165 to D-168 (command above); older entries of `decisions.md` when a line here cites them.
2. Re-verify the main SHA and the open PRs on GitHub. On any mismatch, this file is stale.
3. Act only on the Owner's current instruction. AGENT and PROPOSAL records are not Owner decisions.
4. To update: append to `decisions.md`, replace this file, commit only these two files, push normally (never force), re-read both (`repo-change-protocol` §10). Next entry: D-275.
5. At the start, `git fetch origin main` and compare `git rev-parse HEAD` with `origin/main`. If they differ, now or later, read CLAUDE.md and the skills from `origin/main`, not from the working tree.

## Baseline (re-verify)
- `main` = `c5a67e68c33d583f3699295cb6714ff876d9e055` (merge of PR #307, v2 design findings N1–N7 and ProVerif models, 2026-12-07, D-272; #305 relay MAX_BUNDLE 2048 `ba5da77` (D-268); #304 v2 design `aff9836` (D-266); #302 `11ddf03`; #303 `cb841b6`; earlier merges: D-201 to D-257)
- reliability-system (private) `main` = `70c287e`: Reliability System V1.2-review with the Owner's baseline (D-143).

## Open now
- Open PR (D-272): #306 ML-KEM-1024 and v2 derivation in core-crypto, draft, head `b7e5119` (base `ba5da77`, now one merge behind `main`), fresh Fable review APPROVE, 9 of 9 green; Arcium 2 verdict NEEDS_DISCUSSION (D-273); its five unsupported report claims re-checked by the Builder on the Owner's order: all hold (D-274); PR is `behind` `main` by docs-only #307; the Owner decides «Мерж 306» or a new review. #307 merged (D-272). Owed: tracker PR (N5 v1 weakness; relay's uncapped bundle store, D-268; serde_json `unbounded_depth`, D-261); N2 counter and N5 test in the switch PR.
- PQ handshake order «Р54 а» (D-260), as revised in #304 section 10: (1) the design: done, #304; (2) relay limit 2048: done, #305; (3) core-crypto ML-KEM-1024 + v2 derivation: in work (D-269; vectors from ACVP and Wycheproof only; ml-kem floor 0.3.4); (4) the switch in one PR (formats, start-up gate, one-time migration that retires v1 sessions, notes); (5) stored contact floor; (6) docs and tracker. Ask the Owner before (4): undelivered texts at the switch (give up or re-queue); avoiding the Conflict case.
- PQ decisions (D-259): «К1 а» ML-KEM-1024 inside X3DH, no separate combiner, no new libraries; «К2 а» hard switch, relay first, then both phones, sessions re-created; «К3 а» 2048 bytes for the bundle and the handshake record; «К4 а» five rules into the docs. Report: https://claude.ai/artifact/1XzoQadRHHSvoVdWTLHBUc. Each handshake code PR: rung 4, Arcium 2, the Owner's merge word.
- After that, «Р52 а» (D-258): "laws and release" section, facts re-checked (plan page https://claude.ai/artifact/GA9R6UHQoTRzHNJtek4cYq); Duet's stage B anti-spam research against the code, read-only; home phone test options with prices.
- Owner decisions (D-258): text only, no pictures or attachments (security rule); emoji are plain characters, reactions later. Plan items, rung 4, not started: "delete for everyone", disappearing messages; blocking and complaints with stages B and C.
- Merged before (#274 to #301): D-201 to D-257. Accepted with them: update both devices before chatting (D-243, D-244); relay and phone updated together (D-246); relay redeploy by the Owner when a server exists (D-249); guard.py has four known gaps (D-235); `main` protection binds admins (D-237).
- For the Owner: delete branches on github.com (the session's proxy refuses deletes, 403, D-219). 41 branches are fully in `main` and safe (list in D-219's message to the Owner, re-derive with `git merge-base --is-ancestor`); 223 others are not: check before deleting. All review chats archived (D-258).
- `/skill-doctor` is done (D-171). The Owner: "QC оставляем, решим на проектировании". The Owner keeps all skills as they are (D-221).
- Working scheme (D-172, accepted D-173, page https://claude.ai/artifact/JzLLzbnkCuVN13PYVi9nVD). Board https://claude.ai/artifact/WRCc8usLjLaR8urG9z8TAV, New York time (D-181): republish whenever this file changes. Duet on request only, no GitHub (D-176, D-177). Review chats have no add_repo tool (D-184).
- Tor 4.1 done in code (decisions D-189 to D-195; #274 to #279). Stage 2 (app on the phone) when the Owner is home (D-188; APK artifact 15253250598, from `main` `7b45cdac`, with Tor and #277, expires 2026-12-05 07:05 UTC, rebuild with `workflow_dispatch` of `android-ci.yml` if later (D-222); stage 2 has no relay, D-187). One Android phone. Open: push test; server and computer.

## Standing rule
Only the Owner switches to Fable 5.2 (D-034); since D-241 hard tasks may go to Fable, the rest on Opus. Subagents and created chats inherit the caller's model, so always name a non-Fable one (D-165 §6, D-167).

## Waiting for the Owner
- Production relay hosting: the Owner is renting a server (D-026); the code is merged (D-035); deploy with `docs/RELAY-DEPLOY.md`.
- Publishing the PSI circuit file before any deploy (R-19, `docs/HOME-DEPLOY.md` Step 1b). Release-signing key.
- R-18 (b) StrongBox / Keystore flags: needs a phone test.
- Reliability plan (D-080): only step 3.2 is left (phone power-loss test, needs a physical phone).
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
