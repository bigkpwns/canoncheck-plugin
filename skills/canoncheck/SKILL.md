---
name: canoncheck
description: Audit and reconcile live-state vs. knowledge-store drift.
---

# canoncheck Reconciliation Skill

Use this skill when auditing or reconciling drift between live host/config state and durable knowledge stores (Obsidian/Markdown docs, `SKILL.md` files, flat memory files, semantic/SQLite memory stores, and repository truth in coding-agent repos).

## Core Workflow (Minimal Recon, Verified Outcomes)

1. **Run the deterministic auditor first (read-only):**
   - In Hermes: call `canoncheck_run` (or run `hermes canoncheck run --json` / `/canoncheck json`).
   - For staged Hermes background-review memory edits (`$HERMES_HOME/pending/memory/*.json`): call `canoncheck_pending` (or run `/canoncheck pending` / `/canoncheck pending review`). Review each batch's simulated verdict (`SAFE_TO_APPROVE`, `PIN_CONFLICT`, `STALE_OR_INVALID`, `CONFLICTS_WITH_CANON`) and present clear `/memory pending approve <id>` or `/memory pending reject <id>` recommendations (or merge conflicting batches with user approval). Never silently bypass the pending approval gate.
   - Hermes `/memory pending` accepts `approve` and `reject` (aliases `deny`, `drop`); `discard` is not a subcommand and silently does nothing. After approving a batch, re-read the memory entries it touched: an approved batch can add a stale duplicate entry or push the memory file over its char cap; delete the duplicate and re-run `canoncheck` before reporting clean.
   - Standalone CLI: run `canoncheck run --config <path-to-canoncheck.yaml> --json`.
   - Coding-agent repos: `canoncheck init --repo` generates a lean starter with the `repo_refs` store; `repo_refs` findings (`BROKEN_FILE_REF`, `UNKNOWN_SCRIPT`, `UNKNOWN_ENV_VAR`, `PROBE_ERROR`) mean instruction docs disagree with current repo paths, declared scripts/tasks, or `.env.example`.
   - MCP clients can call `canoncheck_run`, `canoncheck_diff`, `canoncheck_doctor`, and `canoncheck_verify_retire` through the stdio server started by `canoncheck mcp`.
   - Use `canoncheck_doctor` / `canoncheck doctor` (or `canoncheck validate`) if config, store paths, OpenViking, or SSH binary setup is suspect.
   - If `status == "clean"` (`count == 0`), stop immediately and report `CANON_OK`. Do not perform broad exploration.

2. **Reconcile only the flagged items:**
   - `VALUE_DRIFT` on `obsidian` / `skills` / `flat_memory`: read only the flagged `target` around `line`, verify whether live state or the doc is authoritative, update the doc/memory entry, and update `updated:` and `last_verified:` in frontmatter when live-verified.
   - `BROKEN_FILE_REF` / `UNKNOWN_SCRIPT` / `UNKNOWN_ENV_VAR` on `repo_refs`: fix the instruction doc path/script/env reference or restore the declared manifest target. Never add an ignore pattern until you confirm the reference is intentionally illustrative; synthetic examples belong in fenced blocks tagged `example` or `placeholder`.
   - `RETIRED_LEFTOVER` on `obsidian` / `skills` / `flat_memory`: replace or move superseded references into an excluded `## History` section rather than deleting historical context blindly.
   - `RETIRED_LEFTOVER` on `openviking` (or `mem0` / `supermemory` / `hindsight` / `sqlite_query`): inspect each exact `retire_uris` target first. Preserve dated historical events and mixed-content records: for a mixed entity containing both stale and valid facts, edit the stale section in place, label superseded material as historical, and retain unrelated facts. Only delete/forget wholly obsolete records. After updating, submit corrected facts, re-search, and run `canoncheck_verify_retire` / `canoncheck verify-retire <fact-id>` (strictly read-only verification; does not perform deletion).
   - `STALE_VERIFICATION`: verify the component live before bumping `last_verified:`. Never bump `last_verified:` without checking live state.
   - `SOFT_SKIP`: report the check as unverified rather than proof the host is offline. Local SSH launch errors, auth denials, host-key failures, and HTTP 401/403 auth errors surface as `PROBE_ERROR`, never `SOFT_SKIP`. `CANON_OK` can coexist with soft skips; inspect `soft_skips` (or `--verbose` / `/canoncheck verbose`) when checking intermittent hosts.
   - For cron counts, verify `hermes cron list`, `hermes cron doctor`, and enabled vs. stored jobs in `jobs.json`, and reconcile matching claims across Obsidian, memory, and OpenViking while preserving dated snapshots.

3. **Verify zero drift before closing:**
   - Re-run `canoncheck_verify_retire` / `canoncheck verify-retire <fact-id>` for any swept tombstone fact and `canoncheck_run` / `canoncheck run` to confirm `status == "clean"`.
   - Report operational changes and any remaining unresolved items separately. Never claim clean completion if `canoncheck` still reports drift.

## Safety Rules

- Never print secrets, API keys, tokens, or `.env` values from probed configs or `ovcli.conf`. `repo_refs` facts derived from `.env.example` capture key names only.
- Never inspect or modify paths blocked by `deny_path_substrings` (for example, archived OneDrive vaults).
- `repo_refs` is read-only: it parses manifests and checks path existence, never runs documented scripts.
- `canoncheck mcp` is read-only and secret-redacted; keep it that way.
- In `monitor_script` cron jobs and zero-token hooks, use `--offline --quiet --monitor` (and `--acks` when an acks file is present) so clean runs emit nothing (`CANON_OK` without `--quiet`) and drift emits deterministic, timestamp-free findings for hash-gated agent wakeup. Antigravity SessionStart hooks add `--format antigravity`.

## Cron Token Hygiene (Scheduled Audits)

- Hard budget: at most 10 tool calls per scheduled run. Reconcile ONLY the flagged drift items; never edit unflagged docs, skills, or notes during a scheduled audit.
- Bounded reads only: NEVER call `read_file` on any file longer than 100 lines without `offset` and `limit` (read ±15 lines around the flagged `target:line`, plus frontmatter lines 1-10 if updating `updated:`/`last_verified:`).
- Do NOT call `skill_view` for auxiliary skills during scheduled drift runs; all required rules are already loaded here.
- Trust pre-collected context packs from `canoncheck_pre_reconcile_win.py` and `canoncheck_pending` verdicts: for `SAFE_TO_APPROVE` pending batches, apply cleanly via the `memory` tool and delete the processed pending JSON without ad-hoc PowerShell or SMB verification retry loops.
