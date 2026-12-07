# Checkpoint — Arcium Messenger

> **Snapshot, not authority.** True only as of `Updated`; it never authorizes
> an action. Verify each line against its source before acting; the source
> wins. Public repository — no secrets. Replace wholesale; git keeps history.

Updated: 2026-12-06 UTC (after D-257), by the Builder chat "Arcium 1.1" (013Fd9vynW9zatywT2BMTB1h), successor of "Arcium 1" (013Fd9w25yw1w75yseYxbKXy; D-165, D-169)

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
4. To update: append to `decisions.md`, replace this file, commit only these two files, push normally (never force), re-read both (`repo-change-protocol` §10). Next entry: D-258.
5. At the start, `git fetch origin main` and compare `git rev-parse HEAD` with `origin/main`. If they differ, now or later, read CLAUDE.md and the skills from `origin/main`, not from the working tree.

## Baseline (re-verify)
- `main` = `5b5218b70c55e2466c4a50e719b0780552afd6a3` (merge of PR #301, tracker update, 2026-12-07, D-257; #300 docs `6e7e599`; #298 reason 4 `cf416af`; #299 note heading `88b04b5`; #297 hybrid `345d273`; #296 ml-kem `ca58332`; #295 S2b `d1cfd0a`; #294 S1 `e3ad4cd`; #293 `9162a0a`; #292 padding `f0c1c60`; #290 `7d18265`; #291 tracker `d95baaf`; #289 wording `61fdded`; #285 guard.py `1d82c03`; #288 tracker `777e884`; #287 arti 0.49 `fa153a1`; #286 RUSTSEC fix `08114ce`)
- reliability-system (private) `main` = `70c287e`: Reliability System V1.2-review with the Owner's baseline (D-143).

## Open now
- Arcium: merged on the Owner's words, without Arcium 2: #280 (tracker note for #276, #277) `dd6c17a`, #281 (security-review skill: Tor paths and time bounds) `1f67f7f`, #282 (two skill references: Tor is used for an onion relay) `b786133` (D-210, D-211). Earlier (D-209): #276 (Settings route label and Tor state) `df33691`, #277 (core fixes R275-1, R275-2, relay race) `a7166fe`, #278 (tracker: Tor for onion relays at `2578962`) `705057a`, #279 (security checklist, AGENT_CONTROL) `cdbf9d3`. Earlier: #275 (Tor 4.1 core) `2578962` with Arcium 2 APPROVE (D-202 to D-205); #274 (NeedsUpdate) `ff31f93` (D-201). reliability-system: no open PR.
- Claude Code Projects: not now («Р24 а», D-216); Arcium 2 stays out (D-214). Revisit with a computer, when cloud threads run hooks, or with parallel work (D-215).
- Merged 2026-12-05 on the Owner's words: #286 `08114ce`, #287 `fa153a1`, #288 `777e884`, #285 `1d82c03` (D-231, D-233, D-236). #285 has four known gaps, documented («Р38 а», D-235). Р28 done 2026-12-06 (D-237): merge commits only; `main` protection binds admins (`enforcement_level: everyone`). Р34 research done (D-238). The Owner's «Да» (D-239) approved items 1–7: stage A (wording, padding, S1, S2b), 1.2 fixes D-2 and D-1, «Р39 а» PQ prep; merged: item 1 (#289), the 1.2 tracker (#291), item 5 (#290) (D-240 to D-242); item 2 padding (#292, Arcium 2 NEEDS_DISCUSSION F1 accepted: update both devices first) (D-243). Item 6 (#293) merged (D-245). Item 3 (#294, Arcium 2 NEEDS_DISCUSSION, version break accepted: relay and phone updated together) merged (D-246). Item 4 (#295, «Р46 а») merged (D-249); relay redeploy by the Owner when a server exists. Item 7a (#296) merged (D-250). 7b (#297) merged after Arcium 2 APPROVE (D-253). 7c (#298) merged after Arcium 2 NEEDS_DISCUSSION accepted (D-255); «Р49 а» done as #299 (D-254). The D-239 plan is complete: #300 (docs, «Р51 а») and #301 (tracker) merged (D-257). Nothing from D-239 is left; next work needs a new Owner decision.
- For the Owner: delete branches on github.com (the session's proxy refuses deletes, 403, D-219). 41 branches are fully in `main` and safe (list in D-219's message to the Owner, re-derive with `git merge-base --is-ancestor`); 223 others are not: check before deleting. #275 review chat archived (D-219).
- `/skill-doctor` is done (D-171). The Owner: "QC оставляем, решим на проектировании". The Owner keeps all skills as they are (D-221).
- Working scheme (D-172, accepted D-173, page https://claude.ai/artifact/JzLLzbnkCuVN13PYVi9nVD). Board https://claude.ai/artifact/WRCc8usLjLaR8urG9z8TAV, New York time (D-181): republish whenever this file changes. Duet on request only, no GitHub (D-176, D-177). Review chats have no add_repo tool (D-184).
- Tor 4.1 done in code (decisions D-189 to D-195; #274 to #279). Stage 2 (app on the phone) when the Owner is home (D-188; APK artifact 15253250598, from `main` `7b45cdac`, with Tor and #277, expires 2026-12-05 07:05 UTC, rebuild with `workflow_dispatch` of `android-ci.yml` if later (D-222); stage 2 has no relay, D-187). One Android phone. Open: push test; server and computer.
- Optional: the `audit/usage.py` double count in reliability-system (D-151).

## Recently done (older: `decisions.md`)
- 5 Dec (D-230 to D-236): RUSTSEC-2026-0620 fixed (#286), arti 0.49 (#287), tracker (#288), guard.py for `gh api` (#285).
- 28 Nov (D-208 to D-218): #276 to #284 merged (Tor route on Settings, core fixes, tracker notes, skills, R-14 tests).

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
Two phones with a local relay (incl. background receive with the screen off); Pixel instrumentation; APK and `.so` signature check; H-8 on a release build; F-9 on a phone; devnet deploy at home (`docs/HOME-DEPLOY.md`).
