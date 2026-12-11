# Checkpoint — Arcium Messenger

> **Snapshot, not authority.** True only as of `Updated`; it never authorizes
> an action. Verify each line against its source before acting; the source
> wins. Public repository — no secrets. Replace wholesale; git keeps history.

Updated: 2026-12-11 18:48 UTC (after D-363), by the Builder chat "Arcium 1.9" (013Fd9vzfcTGEYfnSvpAZLrc), which took over from 1.8 (D-360, D-361); read D-359 (Р71–Р74), D-360 (task of step 4), D-362 (the Owner's «Да» and requirements) and D-363 (state of the code) after D-165..168

## Read first
The session hook shows only the first 8,000 bytes of this file and almost nothing of `decisions.md`. The handoff from Arcium 1 (roles, how a change travels, the Arcium 2 review recipe, platform facts, open items) is entry **D-165**, with the Owner's order in D-166 and corrections in D-167 and D-168 (the later entry wins). Read all four in full before any work:
`git fetch origin continuity && git show origin/continuity:decisions.md | sed -n '/^D-165 /,$p'`
Keep this file under about 7,000 bytes.

## How to write to the Owner (D-086)
OWNER RULE (D-282, latest, wins over the header below): first one line: what to type; then 2–3 short sentences in plain words, no terms, no commit numbers; details only when asked.
Russian, plain words, result first, one step at a time. Since D-178: the Owner's eight answer rules (answer or step first, 2 minutes to read, "Что я опустил:", sparring before final plans); an adapted paste-in text was given (D-179): header "Твой шаг / Проверено / Сомнение" instead of the closing next-step line. The Owner's step and exact text go in the header, not at the end; a simple question gets a one-line answer.

## Resume procedure
1. Read this file and D-165 to D-168 (command above); older entries of `decisions.md` when a line here cites them.
2. Re-verify the main SHA and the open PRs on GitHub. On any mismatch, this file is stale.
3. Act only on the Owner's current instruction. AGENT and PROPOSAL records are not Owner decisions.
4. To update: append to `decisions.md`, replace this file, commit only these two files, push normally (never force) (`repo-change-protocol` §10). Next entry: D-364.
5. At the start, `git fetch origin main` and compare `git rev-parse HEAD` with `origin/main`. If they differ, now or later, read CLAUDE.md and the skills from `origin/main`, not from the working tree.

## Baseline (re-verify)
- `main` = `287eebea05bdc4f2875df28c453254ee7497c2af` (merge of PR #320, step 3b: the rekey inside the ratchet in `core-crypto`, 2026-12-11, D-357; #319 `23747b5` (D-349); #318 `6fe40d2` (D-340); #317 `92d4c93` (D-334); #316 `409d89b` (D-324); #315 `3d6dc86` (D-321); earlier merges: D-201 to D-319)
- reliability-system (private) `main` = `70c287e`: Reliability System V1.2-review with the Owner's baseline (D-143).

## Open now
- No open PR. Step 3 done (#319, #320). Owner answers for version 3 (D-359): Р71 а, Р72 а, Р73 а (migration as for version 2), Р74 б ("delete for everyone" and disappearing messages in a separate update right after version 3). Step 4 (the switch, one PR) IN PROGRESS by Builder "Arcium 1.9" on the Owner's «Да» (D-362): branch `pq/v3-switch`, first commit `09dc5a1` pushed (D-363: what it holds, what is left), all workspace tests green there; no PR yet; the Builder works alone up to a ready PR and a fresh reviewer, pushes and writes an entry after every commit, merges nothing; questions for the Owner: none. MANDATORY for the switch PR (D-342): raw `send_message`/`pending_outgoing` on a held session; a handshake below the stored floor on the accept path; the session's version byte (and one exact (version, suite) mapping, D-346); the Owner's migration answers for version 3 first. #317 merged (D-334): the version-3 design (Т1 б, Т2 а, Т3 а, Т4 а, Т6 а, Р66 б, Р69 а, Р70 а).
- «Законы и выпуск» and «Р67» deferred by the Owner until the main work is done (D-320). #312 merged (D-314); its code = first code PR of version 3 («Р66 б»).
- For the Owner, any time: every Arcium 2 chat up to #320 is archived (D-343, D-344, D-358; next review chat: pass effort "high", D-343); delete merged branches.
- Version 3 code order (design section 15): floor and hold («Р66 б») → core-crypto → the switch → NET-MESSAGING and tracker. Later: «Законы и выпуск»; fuzz targets PR if useful, not in CI.
- PQ handshake order «Р54 а» (D-260): all done except the floor's use with version 3.
- PQ decisions «К1 а»–«К4 а» (D-259). Each handshake code PR: rung 4, Arcium 2, the Owner's merge word.
- After that, «Р52 а» (D-258): "laws and release" section (Duet research received, D-285: Play CSS, reports under E2EE; report contents = Owner decision), facts re-checked (plan page https://claude.ai/artifact/GA9R6UHQoTRzHNJtek4cYq); Duet's stage B anti-spam research against the code, read-only; home phone test options with prices.
- Owner decisions (D-258): text only, no pictures or attachments (security rule); emoji are plain characters, reactions later. Plan items, rung 4, not started: "delete for everyone", disappearing messages; blocking and complaints with stages B and C.
- Merged before (#274 to #301): D-201 to D-257. Accepted with them: update both devices before chatting (D-243, D-244); relay and phone updated together (D-246); relay redeploy by the Owner when a server exists (D-249); guard.py has four known gaps (D-235); `main` protection binds admins (D-237).
- Branch deletes are the Owner's, on github.com (proxy 403, D-219).
- Working scheme (D-172, accepted D-173, page https://claude.ai/artifact/JzLLzbnkCuVN13PYVi9nVD). Board https://claude.ai/artifact/WRCc8usLjLaR8urG9z8TAV, New York time (D-181): republish whenever this file changes. Duet on request only, no GitHub (D-176, D-177). Review chats have no add_repo tool (D-184).
- Tor 4.1 done in code (decisions D-189 to D-195; #274 to #279). Stage 2 (app on the phone) when the Owner is home (D-188; APK artifact 15253250598, from `main` `7b45cdac`, with Tor and #277, expires 2026-12-05 07:05 UTC, rebuild with `workflow_dispatch` of `android-ci.yml` if later (D-222); stage 2 has no relay, D-187). One Android phone. Open: push test; server and computer.

## Standing rule
Models: `CLAUDE.md` «Режим работы» on `main` is the rule (since D-319): only the Owner switches a session or child session to Fable; subagents on a model no dearer than Opus, named explicitly; Fable for a subagent only on a hard task.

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
