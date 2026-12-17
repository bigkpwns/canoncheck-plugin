"""Hermes CLI subcommand `hermes canoncheck {run,diff,list,doctor,verify-retire,suggest,init,setup-cron}`."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import onboarding, pending, runtime

_MONITOR_WRAPPER_TEMPLATE = '''#!/usr/bin/env python3
"""Deterministic 0-token monitor_script wrapper for `hermes canoncheck`."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERMES_BIN = {hermes_bin!r}
CONFIG_PATH = {config_path!r}
ACKS_PATH = {acks_path!r}
TIMEOUT_SECONDS = 120


def main() -> int:
    cmd = [HERMES_BIN, "canoncheck", "run", "-c", CONFIG_PATH, "--monitor"]
    if Path(ACKS_PATH).is_file():
        cmd.extend(["--acks", ACKS_PATH])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS,
        shell=False,
    )
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
'''


def setup_parser(parser: Any) -> None:
    sub = parser.add_subparsers(dest="canoncheck_command", metavar="<command>")

    run_p = sub.add_parser("run", help="Run live probes and knowledge-store drift checks")
    run_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    run_p.add_argument("--fact", action="append", default=[], help="Restrict to fact id (repeatable)")
    run_p.add_argument("--store", action="append", default=[], help="Restrict to store name (repeatable)")
    run_p.add_argument("--tag", action="append", default=[], help="Restrict to fact tag (repeatable)")
    run_p.add_argument("--workers", type=int, default=4, help="Parallel worker threads (default: 4)")
    run_p.add_argument("--offline", action="store_true", help="Skip network probes/stores as SOFT_SKIP")
    run_p.add_argument(
        "--fail-on",
        choices=["info", "warn", "error"],
        default="error",
        help="Minimum finding severity causing exit code 1 (default: error)",
    )
    run_p.add_argument("--receipt", default=None, help="Write SHA-256-hashed compliance receipt JSON")
    run_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing on clean run")
    run_p.add_argument("-v", "--verbose", action="store_true", help="Include summary, skips, and acks")
    run_p.add_argument("--json", action="store_true", help="Shorthand for --format json")
    run_p.add_argument(
        "--format",
        choices=["text", "json", "github", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    run_p.add_argument("--state", default=None, help="Optional JSON state file for flapping debounce")
    run_p.add_argument("--acks", default=None, help="Optional JSON risk-acceptance file (defaults to HERMES_HOME/canoncheck-acks.json if present)")
    run_p.add_argument(
        "--monitor",
        action="store_true",
        help="Exit 0 even on drift (for hash-gated monitor_script cron wrappers)",
    )

    diff_p = sub.add_parser("diff", help="Render a human-readable live vs. store status table")
    diff_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    diff_p.add_argument("--fact", action="append", default=[], help="Restrict to fact id (repeatable)")
    diff_p.add_argument("--store", action="append", default=[], help="Restrict to store name (repeatable)")
    diff_p.add_argument("--tag", action="append", default=[], help="Restrict to fact tag (repeatable)")
    diff_p.add_argument("--workers", type=int, default=4, help="Parallel worker threads (default: 4)")
    diff_p.add_argument("--offline", action="store_true", help="Skip network probes/stores as SOFT_SKIP")

    list_p = sub.add_parser("list", help="List configured stores, facts, probes, and tombstones")
    list_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    list_p.add_argument("--tag", action="append", default=[], help="Restrict to fact tag (repeatable)")
    list_p.add_argument("--json", action="store_true", help="Emit JSON output")

    val_p = sub.add_parser("validate", help="Static zero-I/O config, regex, and schema preflight")
    val_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    val_p.add_argument("--json", action="store_true", help="Emit JSON output")

    doc_p = sub.add_parser("doctor", help="Validate config, stores, SSH binary, and OpenViking status")
    doc_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output")

    pend_p = sub.add_parser(
        "pending",
        help="Read-only pre-approval audit of staged Hermes pending memory batches",
    )
    pend_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    pend_p.add_argument("--offline", action="store_true", help="Skip network probes during simulation")
    pend_p.add_argument("--json", action="store_true", help="Emit JSON output")
    pend_p.add_argument(
        "--monitor",
        action="store_true",
        help="Emit CANON_OK when empty and exit 0 (for hash-gated cron wrappers)",
    )
    pend_p.add_argument(
        "--fail-on-pending",
        action="store_true",
        help="Exit 1 whenever any pending batch is staged (even if SAFE_TO_APPROVE)",
    )

    ret_p = sub.add_parser(
        "verify-retire", help="Read-only sweep of retired tombstones for one fact id"
    )
    ret_p.add_argument("fact_id", help="Fact id whose retired values should be swept")
    ret_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    ret_p.add_argument("--store", action="append", default=[], help="Restrict to store name")
    ret_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing when clean")
    ret_p.add_argument("--json", action="store_true", help="Emit JSON output")

    sug_p = sub.add_parser("suggest", help="Scan a docs/vault directory and emit starter YAML assertions")
    sug_p.add_argument("directory", help="Directory to scan read-only")
    sug_p.add_argument("-o", "--output", default=None, help="Optional file path to write YAML")
    sug_p.add_argument("--force", action="store_true", help="Overwrite existing output file")

    init_p = sub.add_parser("init", help="Write a starter canoncheck.yaml in HERMES_HOME")
    init_p.add_argument("-o", "--output", default=None, help="Destination YAML path")
    init_p.add_argument(
        "--hermes",
        action="store_true",
        help="Auto-detect stores/facts from active HERMES_HOME (read-only, zero secrets)",
    )
    init_p.add_argument("--force", action="store_true", help="Overwrite existing file")

    cron_p = sub.add_parser(
        "setup-cron",
        help="Write a 0-token monitor_script wrapper and print/apply the Hermes cron job",
    )
    cron_p.add_argument("--schedule", default="10 7 * * *", help="Cron expression (default: 10 7 * * *)")
    cron_p.add_argument("--timezone", default="America/Chicago", help="IANA timezone")
    cron_p.add_argument("--deliver", default="telegram", help="Hermes cron delivery target")
    cron_p.add_argument("--name", default="canoncheck drift audit", help="Cron job name")
    cron_p.add_argument("--script-name", default="canoncheck_monitor.py", help="Monitor script filename under HERMES_HOME/scripts/")
    cron_p.add_argument("--bin", dest="binary", default=None, help="Explicit executable path (defaults to resolved `hermes` CLI)")
    cron_p.add_argument("--apply", action="store_true", help="Also run `hermes cron create` immediately")
    cron_p.add_argument("--force", action="store_true", help="Overwrite existing monitor wrapper")

    parser.set_defaults(func=handle)


def _handle_setup_cron(args: Any) -> int:
    home = runtime.get_hermes_home()
    settings = runtime.load_plugin_settings(hermes_home=home)
    cfg_path = runtime.resolve_config_path(None, hermes_home=home, settings=settings)
    acks_file = runtime.acks_path(hermes_home=home)
    explicit_bin = getattr(args, "binary", None)
    hermes_bin = str(Path(explicit_bin).expanduser()) if explicit_bin else (shutil.which("hermes") or "hermes")

    script_name = Path(getattr(args, "script_name", "canoncheck_monitor.py")).name
    script_path = home / "scripts" / script_name
    if script_path.exists() and not getattr(args, "force", False):
        print(f"Monitor script already exists: {script_path} (pass --force to overwrite)")
    else:
        script_path.parent.mkdir(parents=True, exist_ok=True)
        body = _MONITOR_WRAPPER_TEMPLATE.format(
            hermes_bin=hermes_bin,
            config_path=str(cfg_path),
            acks_path=str(acks_file),
        )
        script_path.write_text(body, encoding="utf-8", newline="\n")
        print(f"Wrote 0-token monitor wrapper to {script_path}")

    prompt = (
        "Run canoncheck_run, reconcile only flagged items per canoncheck:canoncheck "
        "(preserve dated history and mixed OpenViking entities), and re-run canoncheck_run "
        "to confirm CANON_OK."
    )
    cmd = [
        "hermes",
        "cron",
        "create",
        args.schedule,
        prompt,
        "--name",
        args.name,
        "--monitor-script",
        script_name,
        "--skill",
        "canoncheck:canoncheck",
        "--deliver",
        args.deliver,
        "--timezone",
        args.timezone,
        "--catch-up",
        "on",
        "--grace-minutes",
        "360",
    ]
    if not getattr(args, "apply", False):
        print("Dry run (pass --apply to create the cron job). Command:")
        print("  " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
        return 0
    proc = subprocess.run(cmd, check=False, shell=False)
    return proc.returncode


def handle(args: Any) -> int:
    subcmd = getattr(args, "canoncheck_command", None)
    if not subcmd:
        print("usage: hermes canoncheck {run,diff,list,doctor,pending,verify-retire,suggest,init,setup-cron}")
        return 0

    if subcmd == "pending":
        try:
            rep = pending.audit_pending_memory(
                config_path=getattr(args, "config", None),
                offline=bool(getattr(args, "offline", False)),
            )
        except Exception as exc:
            print(f"canoncheck: {exc}", file=sys.stderr)
            return 2
        if getattr(args, "json", False):
            sys.stdout.write(pending.format_pending_json(rep))
        else:
            sys.stdout.write(pending.format_pending_text(rep, monitor=bool(getattr(args, "monitor", False))))
        if getattr(args, "monitor", False) or rep.is_clean:
            return 0
        if getattr(args, "fail_on_pending", False):
            return 1
        has_attention = any(b.verdict != "SAFE_TO_APPROVE" for b in rep.batches)
        return 1 if has_attention else 0

    if subcmd == "setup-cron":
        return _handle_setup_cron(args)

    if subcmd == "init" and getattr(args, "hermes", False):
        home = runtime.get_hermes_home()
        out_path = (
            Path(args.output).expanduser()
            if getattr(args, "output", None)
            else home / runtime.DEFAULT_CONFIG_NAME
        )
        if out_path.exists() and not getattr(args, "force", False):
            print(
                f"canoncheck: '{out_path}' already exists (pass --force to overwrite)",
                file=sys.stderr,
            )
            return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(onboarding.generate_hermes_config(home), encoding="utf-8", newline="\n")
        print(f"Wrote Hermes-wired config to {out_path}")
        return 0

    try:
        settings = runtime.load_plugin_settings()
        runtime.ensure_core_importable(settings=settings)
        from canoncheck.cli import main as core_main
    except runtime.CoreLibraryMissingError as exc:
        print(f"canoncheck: {exc}", file=sys.stderr)
        return 2

    if subcmd == "suggest":
        cli_argv = ["suggest", args.directory]
        if getattr(args, "output", None):
            cli_argv.extend(["-o", args.output])
        if getattr(args, "force", False):
            cli_argv.append("--force")
        return core_main(cli_argv)

    if subcmd == "init":
        out_path = (
            Path(args.output).expanduser()
            if getattr(args, "output", None)
            else runtime.get_hermes_home() / runtime.DEFAULT_CONFIG_NAME
        )
        cli_argv = ["init", "-o", str(out_path)]
        if getattr(args, "force", False):
            cli_argv.append("--force")
        return core_main(cli_argv)

    try:
        cfg_path = runtime.resolve_config_path(
            getattr(args, "config", None),
            settings=settings,
            cwd=Path.cwd(),
        )
    except ValueError as exc:
        print(f"canoncheck: {exc}", file=sys.stderr)
        return 2

    default_acks = runtime.acks_path()
    acks_arg = getattr(args, "acks", None) or (str(default_acks) if default_acks.is_file() else None)

    if subcmd in {"doctor", "validate"}:
        cli_argv = [subcmd, "-c", str(cfg_path)]
        if getattr(args, "json", False):
            cli_argv.append("--json")
        return core_main(cli_argv)

    if subcmd == "list":
        cli_argv = ["list", "-c", str(cfg_path)]
        for t in getattr(args, "tag", None) or []:
            cli_argv.extend(["--tag", t])
        if getattr(args, "json", False):
            cli_argv.append("--json")
        return core_main(cli_argv)

    if subcmd == "diff":
        cli_argv = ["diff", "-c", str(cfg_path), "--workers", str(getattr(args, "workers", 4))]
        for f in getattr(args, "fact", None) or []:
            cli_argv.extend(["--fact", f])
        for s in getattr(args, "store", None) or []:
            cli_argv.extend(["--store", s])
        for t in getattr(args, "tag", None) or []:
            cli_argv.extend(["--tag", t])
        if getattr(args, "offline", False):
            cli_argv.append("--offline")
        if acks_arg:
            cli_argv.extend(["--acks", acks_arg])
        return core_main(cli_argv)

    if subcmd == "verify-retire":
        cli_argv = ["verify-retire", args.fact_id, "-c", str(cfg_path)]
        for s in getattr(args, "store", None) or []:
            cli_argv.extend(["--store", s])
        if getattr(args, "quiet", False):
            cli_argv.append("--quiet")
        if getattr(args, "json", False):
            cli_argv.append("--json")
        return core_main(cli_argv)

    cli_argv = [
        "run",
        "-c",
        str(cfg_path),
        "--workers",
        str(getattr(args, "workers", 4)),
        "--fail-on",
        str(getattr(args, "fail_on", "error")),
    ]
    for f in getattr(args, "fact", None) or []:
        cli_argv.extend(["--fact", f])
    for s in getattr(args, "store", None) or []:
        cli_argv.extend(["--store", s])
    for t in getattr(args, "tag", None) or []:
        cli_argv.extend(["--tag", t])
    if getattr(args, "offline", False):
        cli_argv.append("--offline")
    if getattr(args, "receipt", None):
        cli_argv.extend(["--receipt", args.receipt])
    if getattr(args, "quiet", False):
        cli_argv.append("--quiet")
    if getattr(args, "verbose", False):
        cli_argv.append("--verbose")
    if getattr(args, "json", False):
        cli_argv.append("--json")
    elif getattr(args, "format", "text") != "text":
        cli_argv.extend(["--format", args.format])
    if getattr(args, "state", None):
        cli_argv.extend(["--state", args.state])
    if acks_arg:
        cli_argv.extend(["--acks", acks_arg])
    if getattr(args, "monitor", False):
        cli_argv.append("--monitor")
    return core_main(cli_argv)
