---
name: canoncheck
description: Audit and reconcile live-state vs. knowledge-store drift.
---

# canoncheck Reconciliation Skill

Use this skill when auditing or reconciling drift between live host/config state and durable knowledge stores (Obsidian/Markdown docs, `SKILL.md` files, flat memory files, and semantic/SQLite memory stores).

## Core Workflow (Minimal Recon, Verified Outcomes)

1. **Run the deterministic auditor first (read-only):**
   - In Hermes: call `canoncheck_run` (or run `hermes canoncheck run --json` / `/canoncheck json`).
   - Standalone CLI: run `canoncheck run --config <path-to-canoncheck.yaml> --json`.
   - Use `canoncheck_doctor` / `canoncheck doctor` (or `canoncheck validate`) if config, store paths, OpenViking, or SSH binary setup is suspect.
   - If `status == "clean"` (`count == 0`), stop immediately and report `CANON_OK`. Do not perform broad exploration.

2. **Reconcile only the flagged items:**
   - `VALUE_DRIFT` on `obsidian` / `skills` / `flat_memory`: read only the flagged `target` around `line`, verify whether live state or the doc is authoritative, update the doc/memory entry, and update `updated:` and `last_verified:` in frontmatter when live-verified.
   - `RETIRED_LEFTOVER` on `obsidian` / `skills` / `flat_memory`: replace or move superseded references into an excluded `## History` section rather than deleting historical context blindly.
   - `RETIRED_LEFTOVER` on `openviking` (or `mem0` / `supermemory` / `hindsight` / `sqlite_query`): inspect each exact `retire_uris` target first. Preserve dated historical events and mixed-content records: for a mixed entity containing both stale and valid facts, edit the stale section in place, label superseded material as historical, and retain unrelated facts. Only delete/forget wholly obsolete records. After updating, submit corrected facts, re-search, and run `canoncheck_verify_retire` / `canoncheck verify-retire <fact-id>` (strictly read-only verification; does not perform deletion).
   - `STALE_VERIFICATION`: verify the component live before bumping `last_verified:`. Never bump `last_verified:` without checking live state.
   - `SOFT_SKIP`: report the check as unverified rather than proof the host is offline. Local SSH launch errors, auth denials, host-key failures, and HTTP 401/403 auth errors surface as `PROBE_ERROR`, never `SOFT_SKIP`. `CANON_OK` can coexist with soft skips; inspect `soft_skips` (or `--verbose` / `/canoncheck verbose`) when checking intermittent hosts.
   - For cron counts, verify `hermes cron list`, `hermes cron doctor`, and enabled vs. stored jobs in `jobs.json`, and reconcile matching claims across Obsidian, memory, and OpenViking while preserving dated snapshots.

3. **Verify zero drift before closing:**
   - Re-run `canoncheck_verify_retire` / `canoncheck verify-retire <fact-id>` for any swept tombstone fact and `canoncheck_run` / `canoncheck run` to confirm `status == "clean"`.
   - Report operational changes and any remaining unresolved items separately. Never claim clean completion if `canoncheck` still reports drift.

## Safety Rules

- Never print secrets, API keys, tokens, or `.env` values from probed configs or `ovcli.conf`.
- Never inspect or modify paths blocked by `deny_path_substrings` (for example, archived OneDrive vaults).
- In `monitor_script` cron jobs, use `--monitor` (and `--acks` when an acks file is present) so clean runs emit `CANON_OK` (exit 0) and drift emits deterministic, timestamp-free findings for hash-gated agent wakeup.
