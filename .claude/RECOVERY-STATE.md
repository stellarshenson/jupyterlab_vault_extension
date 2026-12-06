# Recovery State

## RESUMED 2026-10-25 01:15 CET

The brace was lifted and the FIRST ACTION executed. The stopped confirmation round was relaunched fresh as `wf_a4ea1510-1bd` (the cross-session resume of `wf_a0ca38ac-d9c` was refused because its journal lived in the previous session) and returned SHIP at round 3; its two MAJOR entries were adjudicated as re-reports of the round-2 refuted Escape finding, 0 new causes. The final gate run then failed Galata 42/44. Both failures were root-caused and fixed in `ui-tests/tests/vault.spec.ts`: `createVault` asserted `Unlocked` with the default 5 s while the panel changes it only when `POST /vault/passkeys` returns (that POST measured 5,059 ms in the failing run against 136-224 ms in four passing repeats, blocking the server event loop), and `openVault` navigated with `page.goto()` under `autoGoto:false`, so Galata's `?reset` never ran and a saved workspace with an empty main area failed the Launcher readiness check. The fix waits for `aria-busy` to clear (20 s) before the state assertion and navigates with `?reset`. Retest: 10/10 repeats, 17/17 vault spec, 44/44 full suite. A pinned confirmation of the fix under review returned SHIP at round 4 with 0 findings. Jest 273, pytest 528, lint 0 errors, `pm-tools check` 0; acceptance criteria 0 open / 256 closed / 3 rejected; defects 0 open / 37 closed. Journal entry 65 written; `journal-tools layout` moved the journal to `.agents/JOURNAL.md` with `.claude/JOURNAL.md` as a symlink. Version 1.1.66. Remaining: journal layout change, 8 modified files and untracked `docs/explainers/vault-key-slots.html`, `.agents/JOURNAL.md`, `.agents/JOURNAL_ARCHIVE.md` await the Star Colonel's commit word; a release is a separate decision.

## BRACE 2026-10-24 22:55 CEST

**HORIZON: LIMIT** - `brace-horizon` printed `LIMIT 96% seven_day resets 2:00am (7444m)`. The host stays up and the same session returns after the seven-day usage window resets. Nothing detached is at risk.

**FIRST ACTION** - resume this session (`claude --continue` in this project) and relaunch the stopped confirmation round with `Workflow({scriptPath: "/home/lab/.claude/plugins/cache/stellarshenson-marketplace/devils-advocate/1.8.26/skills/adversarial-review/workflows/adversarial-loop.js", args: <tmp/workflows/review-final/args-r3.json>, resumeFromRunId: "wf_a0ca38ac-d9c"})`. If nothing replays from cache, launch the same call without `resumeFromRunId`. On SHIP, goal VAULT_ENTRY_TOOLTIP_DONE is met: report it.

### Stopped workflow

- **Run** - `wf_a0ca38ac-d9c` (task `w14zp3uh0`), confirmation round 3 of the combined review of the whole uncommitted change (entry row tooltip and category suggestion combo), on the final 1.1.66 tree
- **Script** - the installed loop, `/home/lab/.claude/plugins/cache/stellarshenson-marketplace/devils-advocate/1.8.26/skills/adversarial-review/workflows/adversarial-loop.js` (LOOP_CONTRACT 4); run it from that path, never a copy
- **Args** - verbatim in `tmp/workflows/review-final/args-r3.json`: target, scope, bar, lenses (architect, bug-hunter, ux-designer), graph, maxRounds 6, maxChanges 3, research denied, `state` = `tmp/workflows/review-final/state-r2.json` (round 2, shipped), no appliedFixes - a confirmation round
- **Transcript dir** - `/home/lab/.claude/projects/-home-lab-workspace-private-jupyterlab-jupyterlab-passkey-extension/916b62d7-6a64-454c-9657-93aa7e96a8b5/subagents/workflows/wf_a0ca38ac-d9c`
- **Phase reached** - the three confirming reviewers had started; `journal.jsonl` holds 0 completed results, so nothing is salvageable and the round reruns in full
- **Snapshot it reads** - `/tmp/claude-1000/-home-lab-workspace-private-jupyterlab-jupyterlab-passkey-extension/916b62d7-6a64-454c-9657-93aa7e96a8b5/scratchpad/review-snap-final`; if it is gone, rebuild it with the tar, `git diff HEAD`, `git status --short` and `graphify update` commands of the Snapshot step in `tmp/workflows/review-final/run.js`

### Tree

- **Difference from the stop** - none; `git status --porcelain` was identical before and after `TaskStop`
- **Uncommitted, all intended** - `docs/acc-crit-passkey.md`, `package.json`, `package-lock.json` (version 1.1.66), `src/__tests__/vault.spec.ts`, `src/vault/dialogs.ts`, `src/vault/panel.ts`, `style/base.css`, `ui-tests/tests/vault.spec.ts`, untracked `docs/explainers/vault-key-slots.html`; the code is not committed - commit needs the Star Colonel's word

### Running

- **None of this session's compute** - no detached jobs; the JupyterHub server and the Playwright MCP processes are infrastructure and stay up

### Valid results on disk

- **Final gates on 1.1.66** (logs/goal-final-*.log): `pm-tools check` exit 0 (0 errors); acceptance criteria 0 open / 256 closed / 3 rejected; defects 0 open / 37 closed; Jest exit 0, 273/273; lint exit 0, 0 errors / 29 warnings; pytest exit 0, 528 passed; Galata exit 0, 44/44; the build is newer than every source
- **Combined review** (tmp/workflows/review-final/README.md, round1.json, round2.json): round 1 PLAN with 24 findings (1 MAJOR, 23 MINOR) and 3 changes applied as patches r1-c1..3; round 2 SHIP, its one MAJOR (Escape in another field with the list open cancels the dialog) refuted as immaterial
- **Owner decision** - the Star Colonel rejected all 8 open items (7 deferred MINOR findings and the refuted Escape MAJOR) on 2026-10-24
- **Criteria** - ACC-PANEL-258-ROW-TOOLTIP and ACC-PANEL-259-CATEGORY-COMBO closed

### Pending after the goal

- **Journal** - no entry yet for the tooltip, the category combo and the reviews; write it through `/journal:update` (or at release)
- **Commit or release** - awaits the Star Colonel

## BRACE 2026-12-05 22:34 CET (21:34Z) - VAULT_UNLOCK_MESSAGES campaign

**HORIZON: LIMIT** - `brace-horizon` printed `LIMIT 98% seven_day resets 2:00am (7405m)`. The host stays up; this session (263f99b3-d790-4e22-b549-aed771b68270) returns after the seven-day window resets. Detached processes keep running.

### Stopped workflows (paused, no args - both scripts take none)

| Run id | Script | Phase reached | Transcript dir |
|---|---|---|---|
| wf_4ba764ea-2f8 (task wvsf26ijb) | `tmp/workflows/vault-unlock-final-gates/repair.js` | Fix done (`anchors.json` status done, 4 SITES rows +4 lines, test_notification_texts.py 12 passed); Galata agent was waiting on its run | `~/.claude/projects/-home-lab-workspace-private-jupyterlab-jupyterlab-vault-extension/263f99b3-d790-4e22-b549-aed771b68270/subagents/workflows/wf_4ba764ea-2f8` |
| wf_81e15fe9-326 (task wqxsc9tnp) | `tmp/workflows/vault-stall-diag/diag.js` | condition F2 (150 page starts from its own copy `ui-tests-iso`) | same parent dir, `wf_81e15fe9-326` |

- Same session: `Workflow({scriptPath: '<script>', resumeFromRunId: '<run id>'})` replays finished agents from cache. If nothing replays, relaunch `Workflow({scriptPath})`; each agent reads its checkpoint (`anchors.json`, `galata2.json`, `verify2.json`; the diagnosis's files under `tmp/workflows/vault-stall-diag/`) and skips finished steps. Finished agent results: `<transcript dir>/journal.jsonl`
- Tree difference from the stops: none. The 29 modified tracked files equal the list at session start; the only new change is the anchor fix in `jupyterlab_vault_extension/tests/test_notification_texts.py` (already in the list). `/tmp/brace-tree-before.txt` was overwritten by another session's brace and is not evidence

### Detached processes left running (LIMIT: not at risk)

- Repair Galata run: PID 1111717 (`jlpm playwright test` in `ui-tests/`), wrapper PID 1111711, test server PID 1111973; writes `tmp/workflows/vault-unlock-final-gates/galata2.log`, process log `galata2-procs.log`. When the log has its summary line, the resumed repair agent reads it
- Stall diagnosis F2: PID 1022129 (`playwright test` in `vault-stall-diag/ui-tests-iso`), server PID 1022434 from `vault-stall-diag/venv`; logs `vault-stall-diag/F2*.log`

### Valid results on disk

- Adversarial review SHIP, accepted by the owner with no confirmation round: rounds 21 → 2 → 0 findings (wf_8422c5c0-030, wf_001ef484-6e3, wf_8481d787-5e5); state `tmp/workflows/vault-review-r2-fix/round3-state.json`
- Final gates `tmp/workflows/vault-unlock-final-gates/gates.json` (wf_85d2c3a6-2c5, HOLD): `make install` BUMP=none OK 1.2.21, Jest 699/699, lint 0 errors 1 old warning, pytest 1425 passed 1 failed (DEF-NOTIFY-157) 45 skipped, Galata 68/86 - the 18 failures were caused by the stall diagnosis running Galata from the same `ui-tests/` (shared `.tmp-runtime`, `.tmp-passkey-*`); lesson added to `~/.agents/skills/jupyterlab-extension/references/lessons-board.md`

### Pending decisions and work

- DEF-PANEL-152-TIMER-GATE: owner chose "let the diagnosis finish, then decide"; report its result when wf_81e15fe9-326 ends
- After repair verify2 SHIP: close DEF-PANEL-154-RECOVERY-OPEN, DEF-VAULT-155-BARE-HELPER, DEF-DOCS-156-CALLER-LABELS, DEF-NOTIFY-157-STALE-ANCHORS via `pm-tools close --author @kj` with the counts
- Journal entry via `/journal:update` listing wf_46b3c8a8-159, wf_5ca55e8f-89b, wf_81e15fe9-326, wf_8422c5c0-030, wf_001ef484-6e3, wf_8481d787-5e5, wf_85d2c3a6-2c5, wf_4ba764ea-2f8
- Commit of the repo and of the home-repo skill edits (my-git, my-aws, lessons board): awaits the Star Colonel

### FIRST ACTION

`tail -3 tmp/workflows/vault-unlock-final-gates/galata2.log`; then resume `Workflow({scriptPath: 'tmp/workflows/vault-unlock-final-gates/repair.js', resumeFromRunId: 'wf_4ba764ea-2f8'})` and report its verdict.
