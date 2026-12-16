# AGENTS.md

Agent operating guide for `canoncheck-plugin` (first-class Hermes Agent plugin for `canoncheck`).

## Repository boundary

- This repo owns the **Hermes integration layer** (`plugin.yaml`, root `__init__.py`, `canoncheck_plugin/`, `skills/canoncheck/SKILL.md`, `scripts/sync_vendor.py`).
- Do not hand-edit `vendor/canoncheck/`. All core probe/store/engine changes belong in the standalone `canoncheck` repository and are synced here via `python scripts/sync_vendor.py`.

## Commands

```bash
uv sync --extra dev
uv run pytest -q
hermes plugins validate .
python scripts/sync_vendor.py   # refresh vendor/canoncheck from ../canoncheck/src/canoncheck
```

## Architecture map

- `plugin.yaml`: Hermes plugin manifest v2 (`api_version: 1`, `provides_tools`, `provides_hooks: []`, `config_schema`, `pip_dependencies`). Keep `provides_tools` in sync with `register(ctx)`.
- `__init__.py`: Directory-plugin entry point shim (supports both Hermes directory import and package entry point).
- `canoncheck_plugin/__init__.py`: Lazy `register(ctx)` wiring `canoncheck_run`, `canoncheck_verify_retire`, `canoncheck_doctor`, `/canoncheck`, `hermes canoncheck`, and `canoncheck:canoncheck` skill.
- `canoncheck_plugin/runtime.py`: Profile-scoped `$HERMES_HOME` config resolution (`plugins.entries.canoncheck.settings`) and ordered `canoncheck` core loader.
- `canoncheck_plugin/schemas.py`, `tools.py`: Read-only LLM tool schemas and JSON handlers.
- `canoncheck_plugin/slash.py`: 0-token `/canoncheck` gateway command (returns `str`, never calls `print()`).
- `canoncheck_plugin/cli.py`, `onboarding.py`: `hermes canoncheck` CLI subcommands and zero-secret `init --hermes` generator.
- `skills/canoncheck/SKILL.md`: Bundled reconciliation skill (`SKILL_DESCRIPTION` must stay <= 60 chars).

## Non-negotiable invariants

1. **Zero I/O at `register(ctx)` time:** Startup must stay well under Hermes's `load_timeout_seconds`. Defer config reads, imports of core probes, and network calls to handler invocation.
2. **Zero hot-path hooks (`provides_hooks: []`):** Do not attach `post_tool_call` or `pre_llm_call` hooks that run probes on every turn.
3. **Gateway & isolation safety:**
   - Slash command handlers must return strings (never `print()`) and resolve relative paths via `agent.runtime_cwd.resolve_agent_cwd()`.
   - Resolve profile paths strictly under active `$HERMES_HOME` (never fall back across Hermes profiles).
   - Only import Hermes core helpers read-only (`hermes_constants.get_hermes_home`, `agent.runtime_cwd.resolve_agent_cwd`) with safe fallbacks; never monkey-patch Hermes core.
4. **Zero-secret onboarding & read-only guarantees:** `init --hermes` must never read `.env` or copy API keys/tokens into generated YAML. All tools and slash commands are strictly read-only.
5. **OpSec & style:** Never commit private configs, secrets, internal LAN hostnames/IPs, or personal paths. Avoid em dashes in docs and output. Always run `hermes plugins validate .` after changing `plugin.yaml` or registrations.
