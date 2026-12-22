<div align="center">

<img alt="canoncheck: 0-token drift auditor for Hermes Agent" src="assets/banner.jpg" width="100%">

<br>

**0-token deterministic drift detection between live system state and AI agent knowledge stores for [Hermes Agent](https://hermesagent.com).**

[![Hermes Agent](https://img.shields.io/badge/Hermes_Agent-%3E%3D0.21.1-2EE6A6?style=flat-square&labelColor=0D1117)](https://hermesagent.com/docs/user-guide/features/plugins)
[![Python](https://img.shields.io/badge/Python-%3E%3D3.11-38BDF8?style=flat-square&labelColor=0D1117)](#install)
[![Mode](https://img.shields.io/badge/Mode-Read--Only_%C2%B7_0_Hooks-F4F6FA?style=flat-square&labelColor=0D1117)](#security-and-footprint)
[![License](https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square&labelColor=0D1117)](LICENSE)

[Who This Is For](#who-this-is-for) · [Install](#install) · [Quickstart](#quickstart) · [Commands & Tools](#commands-and-tools) · [Memory Providers](#supported-stores-and-probes) · [Settings](#settings) · [Security](#security-and-footprint)

</div>

---

## Why canoncheck

Persistent AI agents accumulate context rot fast. A hostname changes, a cron schedule moves, or a local model route shifts, and stale copies linger across Obsidian runbooks, `SKILL.md` files, `MEMORY.md`, and semantic memory stores until a future session acts on bad facts.

`canoncheck` treats documentation and agent memory as testable assertions against live system state:

- **Zero LLM tokens when clean:** Deterministic probes emit timestamp-free output (`CANON_OK`) so `/canoncheck` and hash-gated `monitor_script` cron jobs skip model turns completely until real drift appears.
- **Tombstone sweeps (`retired:`):** Hunts superseded hostnames, routes, schedules, and paths across every configured store and returns exact file lines or semantic `retire_uris` for surgical cleanup.
- **History-safe:** Skips `## History`, `## Changelog`, archive folders, and dated OpenViking `/memories/events/` records so legitimate historical logs do not create alert noise.
- **Zero extra vendor SDKs:** Core probes and adapters run on Python stdlib + `PyYAML` (already present in Hermes).

> [!IMPORTANT]
> This is a **Hermes Agent plugin** (`requires_hermes: ">=0.21.1"`, `manifest_version: 2`). It ships alongside the standalone, zero-Hermes-dependency [`canoncheck`](https://github.com/bigkpwns/canoncheck) CLI library so non-Hermes users (Claude Code, Antigravity, Codex, CI/CD) can run the same engine independently.

---

## Who this is for

`canoncheck` is built for Hermes users whose agents operate across **real hosts, configs, and multiple memory stores**:

- **Hermes + multi-store memory setups:** Users pairing Obsidian/Markdown runbooks, `SKILL.md` trees, `MEMORY.md`, and an external memory provider (OpenViking, Mem0, Supermemory, Hindsight, or Holographic) who want deterministic contradiction checks and verified fact retirement.
- **Hermes background memory review users (`/memory pending`):** Operators whose background self-improvement reviews stage pending destructive memory edits and want deterministic pre-approval vetting (catching pin collisions, stale pins, tombstone resurrection, and live-fact drift) either interactively or via an opt-in scheduled reconciliation cron.
- **Homelab and local-AI operators:** Multi-host Windows/Linux fleets running local inference (`llama-swap`, `llama.cpp`, Ollama), scheduled cron fleets, and mobile laptops on LAN/VPN (`reachability: soft`).
- **Solo / founding security engineers and small IT/MSP teams:** Enforcing runbook freshness (`last_verified` TTLs), JSON control baselines (`json_all_match`), TLS expiry windows, forbidden-port checks (`expect_open: false`), and decommissioned-host tombstones without a heavy GRC/CMDB stack.
- **Dual-agent workflows:** Running Hermes as an autonomous ops daemon alongside an interactive engineering agent (Antigravity, Claude Code, Codex) where stale memory in one store silently breaks the other.

### When you probably do not need it

- Stateless or purely conversational Hermes usage with no persistent docs or external memory.
- Teams already managing all docs and configs through full GitOps/Terraform + an enterprise CMDB.
- Non-operational notes that do not map to verifiable live system state.

### Scope and practical limits

- **Keep assertions tight on high-value invariants:** `canoncheck` reduces toil when scoped to concrete operational facts (active routes, ports, cron counts, TLS/DNS/headers, critical job contracts, `last_verified` TTLs, and temporary `retired:` tombstones during migrations). Avoid writing brittle regex assertions against casual prose.
- **Concrete factual drift, not subtle semantic drift:** Deterministic probes reliably catch the exact operational breaks (wrong hostname, old schedule, stale model ID, lingering retired URI) at 0 tokens when clean. It does not invoke an LLM to detect nuanced conceptual contradictions in prose.
- **Live-tested vs. mock-tested adapters:** `markdown`/`obsidian`, `skills`, `flat_memory`, `repo_refs`, `openviking`, and Hermes cron/slash/tool flows are verified against live setups. `mem0`, `supermemory`, `hindsight`, and `holographic`/`sqlite_query` presets are currently verified against local mock HTTP/SQLite unit tests; real-world bug reports are welcome.

---

## What you get

| Surface | Entry point | Purpose |
|---|---|---|
| **Read-only LLM tools** (`toolset: canoncheck`) | `canoncheck_run`, `canoncheck_verify_retire`, `canoncheck_doctor`, `canoncheck_pending` | Structured, secret-redacted JSON manifests returned directly to the agent, including in-RAM pre-approval vetting for staged Hermes background-review memory batches. |
| **0-token slash command** | `/canoncheck [verbose \| diff \| list \| doctor \| pending [review] \| json \| verify <fact_id>]` | Runs inside the gateway across CLI, TUI, Desktop, Telegram, and Discord without spending model tokens. |
| **Native Hermes CLI** | `hermes canoncheck {init, run, diff, list, doctor, pending, verify-retire, suggest, setup-cron}` | Profile-aware CLI including `init --hermes` zero-secret onboarding, `pending` memory vetting, and `--monitor` cron gating. |
| **Bundled skill** | `canoncheck:canoncheck` (`skills/canoncheck/SKILL.md`) | Teaches agents the bounded `run -> inspect -> reconcile -> verify-retire` loop, including mixed-entity preservation. |

---

## Install

### From Git (or pinned commit)

```bash
hermes plugins install bigkpwns/canoncheck-plugin --enable
```

For a reproducible, commit-pinned install (recommended):

```bash
hermes plugins install bigkpwns/canoncheck-plugin --ref <40-char-commit-sha> --enable
```

In Hermes Desktop: **Skills -> Plugins -> Install from Git** (supports the same 40-character commit pin).

### Local development link

```powershell
# Windows (NTFS junction)
New-Item -ItemType Junction `
  -Path "$env:LOCALAPPDATA\hermes\plugins\canoncheck" `
  -Target "C:\path\to\canoncheck-plugin"
hermes plugins enable canoncheck
```

```bash
# Linux / macOS
ln -s /path/to/canoncheck-plugin ~/.hermes/plugins/canoncheck
hermes plugins enable canoncheck
```

User plugins are opt-in and installed per profile. Enabling hot-reloads `/canoncheck` in the live gateway; new tools (`canoncheck_run`, `canoncheck_verify_retire`, `canoncheck_doctor`) activate on the next session (or after restarting Hermes).

---

## Quickstart

Generate a profile-wired `canoncheck.yaml` automatically (inspects `$HERMES_HOME` read-only, never reads `.env` or copies secrets):

```bash
hermes canoncheck init --hermes
hermes canoncheck doctor
hermes canoncheck diff
```

`init --hermes` auto-detects:
- `$HERMES_HOME/skills` (`skills` store) and `$HERMES_HOME/memories/MEMORY.md` (`flat_memory` store)
- Sibling Antigravity (`~/.gemini/config/skills` + core config files) and Claude Code (`~/.claude/CLAUDE.md`) setups when present
- `$HERMES_HOME/cron/jobs.json` (enabled cron timezone invariant + up to 3 critical backup/security/health/update/canoncheck cron contracts)
- Active `memory.provider` from `config.yaml` (`openviking`, `mem0`, `supermemory`, `hindsight`, or `holographic` local SQLite), plus a soft TLS cert guard when it uses a custom HTTPS domain
- Local/LAN/Tailscale service ports and self-hosted HTTPS domains referenced in `MEMORY.md` (with `min_days_valid: 2` so short-lived 6-day Let's Encrypt certs pass out of the box)

Then add your Obsidian/Markdown runbooks, live probes, and `retired:` tombstones to `$HERMES_HOME/canoncheck.yaml`.

---

## Commands and tools

### In any chat (0 LLM tokens)

```text
/canoncheck                        # CANON_OK or compact drift list + RETIRE_URIS (0 tokens)
/canoncheck verbose                # includes summary, soft skips, and accepted risks
/canoncheck offline                # local-only checks (skips network probes/stores cleanly)
/canoncheck tag <tag>              # filter audit to facts matching <tag>
/canoncheck diff                   # live vs. store status table (parallel --workers)
/canoncheck list                   # configured stores, facts, severities, tags, and tombstones
/canoncheck validate               # zero-I/O config, regex, and schema preflight
/canoncheck doctor                 # config, store paths, OpenViking status, and SSH binary check
/canoncheck pending [json|review]  # vet staged Hermes pending memory batches in RAM (0 tokens; `review` hands off to agent)
/canoncheck json                   # full JSON reconciliation manifest
/canoncheck reconcile              # 0-token audit; queues agent reconciliation only on drift
/canoncheck ack <id> <14d> [why]   # time-boxed risk acceptance (auto-expires)
/canoncheck unack <id>             # clear an active acceptance
/canoncheck acks                   # list active acceptances
/canoncheck verify <fact_id>       # read-only sweep confirming tombstones are gone
```

### Example outputs

**`hermes canoncheck doctor` (or `/canoncheck doctor`):**

```text
DOCTOR_OK
- [OK] config: Loaded v1 (4 stores, 15 facts)
- [OK] store:hermes_memory: flat_memory ok (1 file(s))
- [OK] store:hermes_skills: skills root ok (C:\Users\alice\AppData\Local\hermes\skills)
- [OK] store:obsidian: markdown root ok (C:\Users\alice\Obsidian\30_Resources\Infrastructure)
- [OK] store:openviking: OpenViking reachable (https://openviking.example.com, HTTP 200)
- [OK] probe:ssh: SSH binary resolved: C:\Program Files\OpenSSH\ssh.exe
```

**`hermes canoncheck diff` (or `/canoncheck diff`):**

```text
FACT                         PROBE         STATUS  LIVE                   DETAIL
---------------------------  ------------  ------  ---------------------  ------
delegation.local_model       file_value    OK      local-llm-35b          clean
desktop.llama_swap_live      http_json     OK      local-llm-35b          clean
desktop.cron_enabled_count   file_value    OK      23                     clean
desktop.cron_timezone        file_value    OK      ok                     clean
fleet.retired_cron_names     retired_only  OK      -                      clean
laptop.soft_ssh              ssh_command   OK      laptop-a               clean
```

**What the agent receives from `canoncheck_run` on drift:**

```json
{
  "count": 1,
  "facts_checked": 11,
  "findings": [
    {
      "code": "RETIRED_LEFTOVER",
      "fact_id": "fleet.retired_cron_names",
      "message": "Retired value still retrievable in OpenViking (Renamed to inference stack update)",
      "observed_value": "llama stack update",
      "retire_uri": "viking://user/alice/memories/entities/infrastructure/llama-stack-scripts.md",
      "store": "openviking",
      "target": "viking://user/alice/memories/entities/infrastructure/llama-stack-scripts.md",
      "verify_cmd": "canoncheck verify-retire fleet.retired_cron_names"
    }
  ],
  "ok": true,
  "retire_uris": [
    "viking://user/alice/memories/entities/infrastructure/llama-stack-scripts.md"
  ],
  "soft_skips": [],
  "status": "drift",
  "stores_checked": ["hermes_memory", "hermes_skills", "obsidian", "openviking"],
  "verify_commands": ["canoncheck verify-retire fleet.retired_cron_names"]
}
```

Note that `canoncheck_verify_retire` and `/canoncheck verify` are **strictly read-only**: they confirm whether tombstones remain after reconciliation and never delete files or memories.

### Pre-approval vetting and triage for staged memory batches (`/canoncheck pending`)

When Hermes background self-improvement stages destructive memory edits under `$HERMES_HOME/pending/memory/*.json`, `canoncheck` simulates each batch strictly in RAM (never modifies `MEMORY.md`, `USER.md`, or pending JSON files) and flags `UNPINNED` / `STALE_PIN`, `PIN_CONFLICT`, `RETIRED_VALUE`, and `WOULD_DRIFT` (plus `FIXES_DRIFT` when a batch resolves active drift).

```text
PENDING_MEMORY count=2
- [PIN_CONFLICT] id=3b666222 target=MEMORY.md ops=1 origin=background_review
    ! [PIN_CONFLICT] Shares matched_entry pin in MEMORY.md with pending batch(es) 2147e962; approving one invalidates the other(s)
    next: Merge or pick one: /memory pending approve 3b666222 (then discard/re-stage conflicting batch)
```

Two ways to use it:

- **Interactive pre-approval (default):** run `/canoncheck pending` (0 tokens) for the scorecard, or `/canoncheck pending review` to hand the vetted manifest to Hermes in chat for merge guidance and exact `/memory pending approve|reject <id>` commands.
- **Opt-in automated cron triage:** add a `command` fact calling `hermes canoncheck pending --offline --fail-on-pending` in `canoncheck.yaml` so your hash-gated daily monitor stays `CANON_OK` (0 tokens) when the pending queue is empty, and wakes Hermes only when batches are staged. In your cron prompt, instruct the woken agent to call `canoncheck_pending`, apply `SAFE_TO_APPROVE` edits via the `memory` tool, merge `PIN_CONFLICT` batches cleanly against live state, discard `STALE_OR_INVALID` or `CONFLICTS_WITH_CANON` batches without applying them, re-run `canoncheck` to confirm `CANON_OK`, and deliver a concise summary of what changed. (`canoncheck` itself remains strictly read-only; only an explicitly opted-in cron prompt authorizes the agent to act on vetted batches.)

Hermes `/memory pending` accepts `approve` and `reject` (`deny` and `drop` are aliases); `discard` is not a subcommand and silently does nothing, so the plugin's recommended actions and skill guidance use `/memory pending reject <id>`. After approving a batch, re-read the memory entries it touched: an approved batch can add a stale duplicate entry or push the memory file over its character cap (observed 4551/4500), so remove the duplicate and re-run `canoncheck` before reporting clean. An agent resolving a batch without slash commands can call the same handler with `hermes_cli.write_approval_commands.handle_pending_subcommand(wa.MEMORY, ["approve"|"reject", id], memory_store=load_on_disk_store())` from the Hermes install environment.

```yaml
  - id: hermes.pending_memory
    description: "Vet staged Hermes background-review memory batches"
    tags: [hermes, memory, pending]
    probe:
      type: command
      argv: ["hermes", "canoncheck", "pending", "--offline", "--fail-on-pending"]
    stores: []
```

---

## Supported stores and probes

### Knowledge store adapters

| Type | Supports |
|---|---|
| `markdown` / `obsidian` | Frontmatter TTL (`last_verified`), `match_mode: first \| any \| all`, inline ```` ```canoncheck ```` blocks, `## History` / `40_Archive` exclusion |
| `skills` | `SKILL.md` trees, retired token sweeps, optional relative-link check (`check_broken_refs`) |
| `flat_memory` | `MEMORY.md`, `USER.md`, `AGENTS.md`, `CLAUDE.md` |
| `repo_refs` | Audits coding-agent instruction files (`CLAUDE.md`, `AGENTS.md`, `README.md`, repo `SKILL.md`) against live repo paths, declared scripts/tasks, and `.env.example` keys |
| `openviking` | First-class REST (`/api/v1/search/find` + `level == 2` `/api/v1/content/read`), `ovcli.conf` + env vars, `/memories/events/` exclusion, exact `retire_uris` |
| `http_search` + presets `mem0`, `supermemory`, `hindsight` | Declarative zero-SDK REST JSON search with env-var auth, nested chunk flattening, and `exclude_id_substrings` |
| `sqlite_query` (`sqlite`, `holographic`) | Strict read-only SQLite (`mode=ro`, `PRAGMA query_only = ON`, parameterized `SELECT`/`WITH` only) |

### Live probes

| Probe | Checks |
|---|---|
| `file_value` | JSON (`json_path`, `json_count_where`, `json_all_match`), YAML (`yaml_path`), TOML (`toml_path`), or `regex` |
| `file_exists` | Required binaries, configs, or scripts exist on disk |
| `file_hash` | SHA-256 baseline check on critical configs or scripts |
| `markdown_value` | Canonical Markdown doc section as source of truth for downstream stores |
| `http_json` / `http_status` | Proxy-free localhost/LAN HTTP GET (`json_path` or `contains_id`) |
| `http_headers` | Verifies security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, etc.) |
| `dns_doh` | DNS-over-HTTPS JSON query (`TXT`/`DMARC`/`SPF`/`CAA`/`A`) |
| `tcp_port` | IPv4-pinned TCP socket check (`expect_open: true \| false`, `reachability: soft`) |
| `tls_cert` | TLS chain verification + `min_days_valid` certificate expiry check |
| `command` | Argv-only local subprocess (`shell=False`) with optional `json_path`/`regex` |
| `ssh_command` | Multi-host fallback (`-4`, `BatchMode=yes`), native Windows OpenSSH preference, fail-closed on local/auth/host-key errors, `reachability: soft` for offline hosts |
| `static` | Declared constant or freshness-only assertion |

---

## 0-token scheduled monitoring (`monitor_script`)

Run the built-in helper to write `$HERMES_HOME/scripts/canoncheck_monitor.py` (with resolved executable, config path, `--acks` passthrough, and 120s timeout) and preview (or apply with `--apply`) the hash-gated Hermes cron job:

```bash
hermes canoncheck setup-cron --schedule "10 7 * * *" --timezone America/Chicago --deliver telegram
hermes canoncheck setup-cron --apply   # create the cron job immediately
```

Active `/canoncheck ack` entries stored in `$HERMES_HOME/canoncheck-acks.json` are automatically honored by slash commands, tools, `hermes canoncheck run` / `diff`, and generated monitor wrappers (via `--acks`). You can also run `hermes canoncheck suggest ./vault` to auto-generate starter YAML assertions from an existing Obsidian vault or docs tree.

---

## Settings

Edit in `config.yaml`, via `hermes plugins config canoncheck`, or in Hermes Desktop under **Capabilities -> Plugins -> canoncheck**:

```yaml
plugins:
  entries:
    canoncheck:
      settings:
        config_path: "canoncheck.yaml"   # relative paths resolve under active $HERMES_HOME
        canoncheck_src_path: ""          # optional path to standalone canoncheck/src
        default_timeout_seconds: 8       # fallback probe timeout (1 to 60)
```

### Core library resolution & standalone releases

The plugin locates the `canoncheck` core library in order:
1. Installed Python package (`canoncheck` in Hermes's Python environment).
2. `plugins.entries.canoncheck.settings.canoncheck_src_path` (or `CANONCHECK_SRC_PATH`).
3. Sibling dev checkout `../canoncheck/src`.
4. Bundled `vendor/canoncheck/`.

Before tagging a self-contained GitHub release for single-command `hermes plugins install`, run:

```bash
python scripts/sync_vendor.py
```

---

## Security and footprint

- **Strictly read-only:** Never modifies live systems, Obsidian notes, skills, `MEMORY.md`, SQLite databases, or remote memory stores (except `hermes canoncheck init`, which only writes a new `canoncheck.yaml` and refuses to overwrite without `--force`).
- **Network scope:** Contacts only endpoints you explicitly declare in `canoncheck.yaml` (`http_json`, `tcp_port`, `tls_cert`, `ssh_command`, `openviking`, `http_search`). Localhost and LAN URLs bypass inherited `HTTP_PROXY`/`HTTPS_PROXY` automatically; HTTP responses are capped at 2 MiB and timeout-bounded.
- **Credentials and redaction:** API keys are read at runtime from environment variables or `ovcli.conf` and never written by `init --hermes`. All text, diff, JSON, and error outputs pass through credential redaction (`api_key`, `token`, `secret`, `password`, `Bearer ...`, `sk-...`, `ghp_...`).
- **Path, SQL, and SSH guardrails:** Blocks NUL bytes, path traversal outside store roots, and configured `deny_path_substrings` (default: `OneDrive`). SQLite stores open strictly read-only (`mode=ro`, `PRAGMA query_only = ON`) and reject non-`SELECT` or multi-statement SQL. SSH exit-255 errors fail closed as `PROBE_ERROR` on local launch, auth, host-key, or unrecognized errors; only explicit network timeouts/refusals qualify for `SOFT_SKIP`.
- **Zero hooks, fast startup, profile isolation:** Declares `provides_hooks: []` and performs zero I/O inside `register(ctx)`. Relative paths resolve strictly under the active profile's `$HERMES_HOME` (no cross-profile fallback).
- **Read-only Hermes core references:** Imports only `hermes_constants.get_hermes_home` and `agent.runtime_cwd.resolve_agent_cwd` read-only with safe fallbacks; never assigns, wraps, or patches Hermes core.

---

## Uninstall

1. Disable the plugin:
   ```bash
   hermes plugins disable canoncheck
   ```
2. Remove the plugin directory or junction at `~/.hermes/plugins/canoncheck` (Windows: `%LOCALAPPDATA%\hermes\plugins\canoncheck`).
3. Restart Hermes.

<div align="center">
<br>
<img alt="canoncheck emblem" src="assets/icon.jpg" width="64">
<br>
<sub>MIT License</sub>
</div>
