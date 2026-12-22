from __future__ import annotations

import argparse
import json
import time
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

import canoncheck_plugin
from canoncheck_plugin import cli as plugin_cli
from canoncheck_plugin import runtime, slash, tools

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


class _MockContext:
    def __init__(self) -> None:
        self.tools: dict[str, dict[str, Any]] = {}
        self.commands: dict[str, dict[str, Any]] = {}
        self.cli_commands: dict[str, dict[str, Any]] = {}
        self.skills: dict[str, dict[str, Any]] = {}

    def register_tool(self, *, name: str, toolset: str, schema: dict[str, Any], handler: Any) -> None:
        self.tools[name] = {"toolset": toolset, "schema": schema, "handler": handler}

    def register_command(self, name: str, handler: Any, *, description: str = "", args_hint: str = "") -> None:
        self.commands[name] = {"handler": handler, "description": description, "args_hint": args_hint}

    def register_cli_command(
        self,
        *,
        name: str,
        help: str,
        setup_fn: Any,
        handler_fn: Any,
        description: str = "",
    ) -> None:
        self.cli_commands[name] = {
            "help": help,
            "setup_fn": setup_fn,
            "handler_fn": handler_fn,
            "description": description,
        }

    def register_skill(self, *, name: str, path: Path, description: str = "") -> None:
        self.skills[name] = {"path": path, "description": description}


def _make_profile_fixture(tmp_path: Path) -> tuple[Path, Path]:
    profile_home = tmp_path / "hermes_profile"
    docs = profile_home / "docs"
    docs.mkdir(parents=True)
    mem = profile_home / "MEMORY.md"

    (docs / "Host.md").write_text(
        f"---\nlast_verified: {date.today().isoformat()}\n---\nEndpoint: http://127.0.0.1:12434\n",
        encoding="utf-8",
    )
    mem.write_text("Endpoint: http://127.0.0.1:12434\n", encoding="utf-8")

    cfg = profile_home / "canoncheck.yaml"
    cfg.write_text(
        f"""version: 1
stores:
  obsidian:
    type: markdown
    root: "{docs.as_posix()}"
  memory:
    type: flat_memory
    files:
      - "{mem.as_posix()}"
facts:
  - id: host.endpoint
    probe:
      type: static
      value: "http://127.0.0.1:12434"
    stores:
      - store: obsidian
        file: "Host.md"
        expect_present: true
        max_age_days: 30
      - store: memory
        expect_present: true
    retired:
      - value: "old.lan:12434"
        reason: "Migrated to localhost"
        sweep_stores: ["obsidian", "memory"]
""",
        encoding="utf-8",
    )
    return profile_home, mem


def test_manifest_and_fast_register() -> None:
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["name"] == "canoncheck"
    assert manifest["manifest_version"] == 2
    assert manifest["api_version"] == 1
    assert set(manifest["provides_tools"]) == {
        "canoncheck_run",
        "canoncheck_verify_retire",
        "canoncheck_doctor",
        "canoncheck_pending",
    }
    assert manifest["provides_hooks"] == []
    assert any("pyyaml" in dep.lower() for dep in manifest["pip_dependencies"])
    assert "config_path" in manifest["config_schema"]

    ctx = _MockContext()
    t0 = time.monotonic()
    canoncheck_plugin.register(ctx)
    elapsed = time.monotonic() - t0

    assert elapsed < 0.5
    assert set(ctx.tools.keys()) == {
        "canoncheck_run",
        "canoncheck_verify_retire",
        "canoncheck_doctor",
        "canoncheck_pending",
    }
    assert "canoncheck" in ctx.commands
    assert "canoncheck" in ctx.cli_commands
    assert "canoncheck" in ctx.skills
    assert ctx.skills["canoncheck"]["path"].is_file()
    assert len(ctx.skills["canoncheck"]["description"]) <= 60

    # Also verify Hermes directory-plugin loading via root __init__.py
    import importlib.util
    import sys

    mod_name = "_hermes_dir_canoncheck_test"
    spec = importlib.util.spec_from_file_location(
        mod_name,
        PLUGIN_ROOT / "__init__.py",
        submodule_search_locations=[str(PLUGIN_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    try:
        spec.loader.exec_module(mod)
        dir_ctx = _MockContext()
        mod.register(dir_ctx)
        assert set(dir_ctx.tools.keys()) == {
            "canoncheck_run",
            "canoncheck_verify_retire",
            "canoncheck_doctor",
            "canoncheck_pending",
        }
    finally:
        sys.modules.pop(mod_name, None)


def test_tools_slash_cli_and_profile_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    profile_home, mem = _make_profile_fixture(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.delenv("CANONCHECK_CONFIG", raising=False)
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: profile_home)

    # Clean run via tool
    out = json.loads(tools.handle_run({}))
    assert out["ok"] is True
    assert out["status"] == "clean"
    assert out["count"] == 0

    # Clean run via /canoncheck slash command
    assert slash.handle("") == "CANON_OK"
    assert "checked facts=1" in slash.handle("verbose")
    assert "Usage:" in slash.handle("help")

    # Introduce retired leftover and verify tool + slash + CLI detect it
    mem.write_text("Endpoint: http://127.0.0.1:12434\nStale: old.lan:12434\n", encoding="utf-8")

    drift_out = json.loads(tools.handle_verify_retire({"fact_id": "host.endpoint"}))
    assert drift_out["ok"] is True
    assert drift_out["status"] == "drift"
    assert drift_out["count"] == 1
    assert drift_out["findings"][0]["code"] == "RETIRED_LEFTOVER"

    slash_verify = slash.handle("verify host.endpoint")
    assert "DRIFT_FOUND count=1" in slash_verify
    slash_json = slash.handle("json")
    assert "```json" in slash_json and '"status": "drift"' in slash_json

    # Blocked OneDrive path rejected cleanly by tool
    blocked = json.loads(tools.handle_run({"config": "C:/Users/test/OneDrive/canoncheck.yaml"}))
    assert blocked["ok"] is False
    assert "safety guard" in blocked["error"].lower()

    # CLI wiring via argparse (`hermes canoncheck run --monitor`, `diff`, `list`, `doctor`)
    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    args = parser.parse_args(["run", "--monitor"])
    capsys.readouterr()
    assert args.func(args) == 0
    assert "DRIFT_FOUND count=1" in capsys.readouterr().out

    # Doctor tool + slash diff/list/doctor
    doc_json = json.loads(tools.handle_doctor({}))
    assert doc_json["ok"] is True
    assert "core_version" in doc_json
    assert "DOCTOR_OK" in slash.handle("doctor")
    assert "host.endpoint" in slash.handle("list")
    assert "host.endpoint" in slash.handle("diff")


def test_hermes_auto_onboarding_zero_secrets_and_runnable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "hermes_home"
    (home / "skills" / "demo").mkdir(parents=True)
    (home / "memories").mkdir(parents=True)
    (home / "cron").mkdir(parents=True)
    ov_conf = tmp_path / "ovcli.conf"
    ov_conf.write_text(json.dumps({"url": "http://127.0.0.1:1933", "api_key": "ov-secret-999"}), encoding="utf-8")

    (home / ".env").write_text("OPENAI_API_KEY=sk-topsecret1234567890\n", encoding="utf-8")
    (home / "config.yaml").write_text(
        f"api_key: sk-configsecret999\nmemory:\n  openviking:\n    ovcli_config_path: {ov_conf.as_posix()}\n",
        encoding="utf-8",
    )
    (home / "memories" / "MEMORY.md").write_text("# Memory\nClean.\n", encoding="utf-8")
    (home / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"id": "j1", "enabled": True, "timezone": "America/Chicago"}]}),
        encoding="utf-8",
    )

    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: home)

    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    args = parser.parse_args(["init", "--hermes"])
    assert args.func(args) == 0

    generated_path = home / "canoncheck.yaml"
    assert generated_path.is_file()
    raw_yaml = generated_path.read_text(encoding="utf-8")
    assert "sk-topsecret1234567890" not in raw_yaml
    assert "sk-configsecret999" not in raw_yaml
    assert "ov-secret-999" not in raw_yaml
    assert "hermes.cron_timezone" in raw_yaml
    assert "openviking:" in raw_yaml

    # Generated config must run cleanly out of the box.
    capsys.readouterr()
    run_args = parser.parse_args(["run", "-c", str(generated_path)])
    assert run_args.func(run_args) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # Richer discovery: sibling AGY store, HTTPS OpenViking TLS guard, critical cron, and MEMORY.md endpoints
    from canoncheck_plugin import onboarding

    fake_user = tmp_path / "fake_user"
    (fake_user / ".gemini" / "config" / "skills").mkdir(parents=True)
    (fake_user / ".gemini" / "config" / "mcp_config.json").write_text("{}", encoding="utf-8")
    ov_conf.write_text(json.dumps({"url": "https://ov.myhomelab.org", "api_key": "ov-secret-999"}), encoding="utf-8")
    (home / "memories" / "MEMORY.md").write_text(
        "# Memory\nWebhook 127.0.0.1:8644, Tailscale 100.64.5.9:12434, Blog https://blog.myhomelab.org\n",
        encoding="utf-8",
    )
    (home / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"id": "bk1", "name": "nightly backup", "enabled": True, "timezone": "America/Chicago"}]}),
        encoding="utf-8",
    )
    rich_yaml = onboarding.generate_hermes_config(home, user_home=fake_user)
    assert "ov-secret-999" not in rich_yaml
    assert "agy_skills:" in rich_yaml
    assert "agy.core_files" in rich_yaml
    assert "edge.tls_openviking" in rich_yaml
    assert "edge.tls_blog_myhomelab_org" in rich_yaml
    assert "hermes.cron.nightly_backup" in rich_yaml
    assert "fleet.port_127_0_0_1_8644" in rich_yaml
    assert "fleet.port_100_64_5_9_12434" in rich_yaml


@pytest.mark.parametrize(
    ("provider", "extra_yaml", "expected_store_type"),
    [
        ("mem0", "  mem0:\n    user_id: alice\n    api_key: secret-m0\n", "mem0"),
        ("supermemory", "  supermemory:\n    api_key: secret-sm\n", "supermemory"),
        ("hindsight", "  hindsight:\n    endpoint: http://127.0.0.1:8888\n    bank_id: main\n", "hindsight"),
        ("holographic", "", "sqlite_query"),
    ],
)
def test_hermes_onboarding_detects_other_memory_providers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    extra_yaml: str,
    expected_store_type: str,
) -> None:
    import sqlite3

    home = tmp_path / f"home_{provider}"
    (home / "memories").mkdir(parents=True)
    (home / "memories" / "MEMORY.md").write_text("# Memory\n", encoding="utf-8")
    if provider == "holographic":
        (home / "holographic").mkdir()
        with sqlite3.connect(home / "holographic" / "memory.db") as conn:
            conn.execute("CREATE TABLE memories (id TEXT, content TEXT)")

    (home / "config.yaml").write_text(
        f"memory:\n  provider: {provider}\n{extra_yaml}",
        encoding="utf-8",
    )
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: home)

    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    assert parser.parse_args(["init", "--hermes"]).func(parser.parse_args(["init", "--hermes"])) == 0

    raw_yaml = (home / "canoncheck.yaml").read_text(encoding="utf-8")
    assert "secret-m0" not in raw_yaml
    assert "secret-sm" not in raw_yaml
    parsed = yaml.safe_load(raw_yaml)
    assert parsed["stores"][provider]["type"] == expected_store_type
    assert parser.parse_args(["run", "-c", str(home / "canoncheck.yaml")]).func(
        parser.parse_args(["run", "-c", str(home / "canoncheck.yaml")])
    ) == 0


def test_slash_reconcile_ack_unack_and_setup_cron(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    profile_home, mem = _make_profile_fixture(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: profile_home)

    injected: list[dict[str, Any]] = []

    class _CtxWithInject:
        def inject_message(self, content: str, *, role: str = "user", session_key: str = "") -> None:
            injected.append({"content": content, "role": role, "session_key": session_key})

    ctx = _CtxWithInject()
    # Clean reconcile does NOT inject a model turn (0 tokens)
    assert slash.handle("reconcile", ctx=ctx, session_key="sess-1") == "CANON_OK"
    assert len(injected) == 0

    # Introduce drift -> reconcile injects bounded JSON manifest
    mem.write_text("Endpoint: http://127.0.0.1:12434\nStale: old.lan:12434\n", encoding="utf-8")
    msg = slash.handle("reconcile", ctx=ctx, session_key="sess-1")
    assert "queued reconciliation turn" in msg
    assert len(injected) == 1
    assert "canoncheck:canoncheck" in injected[0]["content"]

    # Time-boxed /canoncheck ack suppresses the drift
    ack_msg = slash.handle("ack host.endpoint 14d scheduled cutover")
    assert "Accepted `host.endpoint` until" in ack_msg
    assert "host.endpoint" in slash.handle("acks")
    assert slash.handle("") == "CANON_OK"
    assert "ACCEPTED_RISK" in slash.handle("verbose")

    # Unack restores drift detection
    assert "Removed ack" in slash.handle("unack host.endpoint")
    assert "DRIFT_FOUND" in slash.handle("")

    # setup-cron dry run + suggest CLI
    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    capsys.readouterr()
    cron_args = parser.parse_args(["setup-cron"])
    assert cron_args.func(cron_args) == 0
    assert (profile_home / "scripts" / "canoncheck_monitor.py").is_file()
    assert "Dry run" in capsys.readouterr().out

    sug_args = parser.parse_args(["suggest", str(profile_home / "docs")])
    assert sug_args.func(sug_args) == 0
    assert "doc.host.freshness" in capsys.readouterr().out

    # Zero-I/O validate + offline slash subcommands
    assert "CONFIG_OK" in slash.handle("validate")
    assert "DRIFT_FOUND" in slash.handle("offline")
    val_args = parser.parse_args(["validate"])
    assert val_args.func(val_args) == 0


def test_review_regressions_cwd_relative_config_ack_parity_reconcile_false_and_vendor_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import subprocess
    import sys

    profile_home, mem = _make_profile_fixture(tmp_path)
    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: profile_home)

    # 1. Unknown fact_id rejected by /canoncheck ack
    bad_ack = slash.handle("ack does.not.exist 7d nope")
    assert "unknown fact_id" in bad_ack.lower()

    # 2. /canoncheck ack suppresses `hermes canoncheck run` CLI too (parity!)
    mem.write_text("Endpoint: http://127.0.0.1:12434\nStale: old.lan:12434\n", encoding="utf-8")
    assert "Accepted `host.endpoint`" in slash.handle("ack host.endpoint 7d planned")
    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    capsys.readouterr()
    run_args = parser.parse_args(["run"])
    assert run_args.func(run_args) == 0
    assert capsys.readouterr().out == "CANON_OK\n"
    slash.handle("unack host.endpoint")

    # 3. /canoncheck reconcile falls back cleanly when inject_message returns False
    class _DecliningCtx:
        def inject_message(self, content: str, *, role: str = "user", session_key: str = "") -> bool:
            return False

    declined_msg = slash.handle("reconcile", ctx=_DecliningCtx(), session_key="sess-1")
    assert "declined" in declined_msg.lower()
    assert "```json" in declined_msg

    # 4. Relative -c ./custom.yaml resolves from cwd, not HERMES_HOME
    proj_dir = tmp_path / "other_project"
    proj_dir.mkdir()
    custom_cfg = proj_dir / "custom.yaml"
    custom_cfg.write_text(
        'version: 1\nstores: {}\nfacts:\n  - id: cwd.ok\n    probe: {type: static, value: "ok"}\n    stores: []\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(proj_dir)
    capsys.readouterr()
    rel_args = parser.parse_args(["run", "-c", "./custom.yaml"])
    assert rel_args.func(rel_args) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # 5. sync_vendor.py --check passes when sibling repo exists
    sync_script = PLUGIN_ROOT / "scripts" / "sync_vendor.py"
    sibling_src = PLUGIN_ROOT.parent / "canoncheck" / "src" / "canoncheck"
    if sibling_src.is_dir():
        proc = subprocess.run([sys.executable, str(sync_script), "--check"], capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr


def test_pending_memory_vetting_tool_slash_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    profile_home, _ = _make_profile_fixture(tmp_path)
    (profile_home / "memories").mkdir(parents=True, exist_ok=True)
    mem = profile_home / "memories" / "MEMORY.md"
    orig_mem = "Endpoint: http://127.0.0.1:12434\n§\nHost notes: stable desktop build"
    mem.write_text(orig_mem, encoding="utf-8")
    cfg = profile_home / "canoncheck.yaml"
    cfg.write_text(
        cfg.read_text(encoding="utf-8").replace(
            (profile_home / "MEMORY.md").as_posix(), mem.as_posix()
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("HERMES_HOME", str(profile_home))
    monkeypatch.setattr(runtime, "get_hermes_home", lambda: profile_home)

    # 1. Empty pending queue -> clean / PENDING_NONE / monitor CANON_OK
    empty_json = json.loads(tools.handle_pending({}))
    assert empty_json["ok"] is True
    assert empty_json["status"] == "clean"
    assert empty_json["count"] == 0
    assert "PENDING_NONE" in slash.handle("pending")

    parser = argparse.ArgumentParser(prog="hermes canoncheck")
    plugin_cli.setup_parser(parser)
    capsys.readouterr()
    mon_args = parser.parse_args(["pending", "--monitor"])
    assert mon_args.func(mon_args) == 0
    assert capsys.readouterr().out == "CANON_OK\n"

    # 2. Stage 5 batches exercising SAFE_TO_APPROVE, PIN_CONFLICT, STALE_PIN, RETIRED_VALUE, WOULD_DRIFT
    pdir = profile_home / "pending" / "memory"
    pdir.mkdir(parents=True)

    def _stage(bid: str, created: float, ops: list[dict[str, Any]]) -> None:
        (pdir / f"{bid}.json").write_text(
            json.dumps(
                {
                    "id": bid,
                    "subsystem": "memory",
                    "action": "batch",
                    "summary": f"batch {bid}",
                    "origin": "background_review",
                    "created_at": created,
                    "payload": {"action": "batch", "target": "memory", "operations": ops},
                }
            ),
            encoding="utf-8",
        )

    # Conflict pair on the same matched_entry
    _stage(
        "c1",
        100.0,
        [{"action": "patch", "old_text": "stable desktop build", "content": "stable desktop build v2", "matched_entry": "Host notes: stable desktop build"}],
    )
    _stage(
        "c2",
        101.0,
        [{"action": "patch", "old_text": "Host notes", "content": "Desktop notes", "matched_entry": "Host notes: stable desktop build"}],
    )
    # Stale pin
    _stage(
        "s1",
        102.0,
        [{"action": "remove", "old_text": "gone", "matched_entry": "No longer in MEMORY.md"}],
    )
    # Resurrects retired tombstone old.lan:12434
    _stage(
        "r1",
        103.0,
        [{"action": "add", "content": "Fallback route old.lan:12434"}],
    )
    # Breaks live flat_memory assertion (Endpoint: http://127.0.0.1:12434 -> wrong port)
    _stage(
        "d1",
        104.0,
        [{"action": "patch", "old_text": "http://127.0.0.1:12434", "content": "http://127.0.0.1:9999", "matched_entry": "Endpoint: http://127.0.0.1:12434"}],
    )
    # Clean standalone add
    _stage("ok1", 105.0, [{"action": "add", "content": "Backup verified nightly."}])

    res = json.loads(tools.handle_pending({}))
    assert res["ok"] is True
    assert res["status"] == "pending"
    assert res["count"] == 6
    by_id = {b["id"]: b for b in res["batches"]}
    assert by_id["ok1"]["verdict"] == "SAFE_TO_APPROVE"
    assert by_id["c1"]["verdict"] == "PIN_CONFLICT"
    assert by_id["c2"]["verdict"] == "PIN_CONFLICT"
    assert by_id["s1"]["verdict"] == "STALE_OR_INVALID"
    assert by_id["r1"]["verdict"] == "CONFLICTS_WITH_CANON"
    assert any(i["code"] == "RETIRED_VALUE" for i in by_id["r1"]["issues"])
    assert by_id["d1"]["verdict"] == "CONFLICTS_WITH_CANON"
    assert any(i["code"] == "WOULD_DRIFT" for i in by_id["d1"]["issues"])

    # Slash text + review injection
    text_out = slash.handle("pending")
    assert "PENDING_MEMORY count=6" in text_out
    assert "[PIN_CONFLICT] id=c1" in text_out
    assert "[SAFE_TO_APPROVE] id=ok1" in text_out

    injected: list[str] = []

    class _InjectCtx:
        def inject_message(self, content: str, *, role: str = "user", session_key: str = "") -> bool:
            injected.append(content)
            return True

    rev_out = slash.handle("pending review", ctx=_InjectCtx(), session_key="sess-pending")
    assert "queued agent review turn" in rev_out.lower()
    assert len(injected) == 1 and "PIN_CONFLICT" in injected[0]

    # CLI exits 1 when attention batches exist
    capsys.readouterr()
    cli_args = parser.parse_args(["pending", "--json"])
    assert cli_args.func(cli_args) == 1
    assert json.loads(capsys.readouterr().out)["count"] == 6

    # Strictly read-only: MEMORY.md must be byte-identical
    assert mem.read_text(encoding="utf-8") == orig_mem


def test_ensure_core_importable_evicts_namespace_package(monkeypatch: pytest.MonkeyPatch) -> None:
    import sys
    import types
    from canoncheck_plugin import runtime

    ns_pkg = types.ModuleType("canoncheck")
    ns_pkg.__file__ = None
    ns_pkg.__path__ = []  # mimics PEP 420 empty namespace package from cwd
    monkeypatch.setitem(sys.modules, "canoncheck", ns_pkg)
    for k in list(sys.modules):
        if k.startswith("canoncheck."):
            monkeypatch.delitem(sys.modules, k, raising=False)

    mod = runtime.ensure_core_importable(settings={})
    assert getattr(mod, "__file__", None) is not None
    import canoncheck.config  # noqa: F401
    assert hasattr(canoncheck.config, "load_config")
