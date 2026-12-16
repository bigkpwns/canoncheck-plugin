"""Hermes CLI subcommand `hermes canoncheck {run,diff,list,doctor,verify-retire,init}`."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from . import onboarding, runtime


def setup_parser(parser: Any) -> None:
    sub = parser.add_subparsers(dest="canoncheck_command", metavar="<command>")

    run_p = sub.add_parser("run", help="Run live probes and knowledge-store drift checks")
    run_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    run_p.add_argument("--fact", action="append", default=[], help="Restrict to fact id (repeatable)")
    run_p.add_argument("--store", action="append", default=[], help="Restrict to store name (repeatable)")
    run_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing on clean run")
    run_p.add_argument("-v", "--verbose", action="store_true", help="Include summary and soft skips")
    run_p.add_argument("--json", action="store_true", help="Emit JSON reconciliation manifest")
    run_p.add_argument(
        "--monitor",
        action="store_true",
        help="Exit 0 even on drift (for hash-gated monitor_script cron wrappers)",
    )

    diff_p = sub.add_parser("diff", help="Render a human-readable live vs. store status table")
    diff_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    diff_p.add_argument("--fact", action="append", default=[], help="Restrict to fact id (repeatable)")
    diff_p.add_argument("--store", action="append", default=[], help="Restrict to store name (repeatable)")

    list_p = sub.add_parser("list", help="List configured stores, facts, probes, and tombstones")
    list_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    list_p.add_argument("--json", action="store_true", help="Emit JSON output")

    doc_p = sub.add_parser("doctor", help="Validate config, stores, SSH binary, and OpenViking status")
    doc_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output")

    ret_p = sub.add_parser(
        "verify-retire", help="Read-only sweep of retired tombstones for one fact id"
    )
    ret_p.add_argument("fact_id", help="Fact id whose retired values should be swept")
    ret_p.add_argument("-c", "--config", default=None, help="Path to canoncheck YAML config")
    ret_p.add_argument("--store", action="append", default=[], help="Restrict to store name")
    ret_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing when clean")
    ret_p.add_argument("--json", action="store_true", help="Emit JSON output")

    init_p = sub.add_parser("init", help="Write a starter canoncheck.yaml in HERMES_HOME")
    init_p.add_argument("-o", "--output", default=None, help="Destination YAML path")
    init_p.add_argument(
        "--hermes",
        action="store_true",
        help="Auto-detect stores/facts from active HERMES_HOME (read-only, zero secrets)",
    )
    init_p.add_argument("--force", action="store_true", help="Overwrite existing file")

    parser.set_defaults(func=handle)


def handle(args: Any) -> int:
    subcmd = getattr(args, "canoncheck_command", None)
    if not subcmd:
        print("usage: hermes canoncheck {run,diff,list,doctor,verify-retire,init} [options]")
        return 0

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
        )
    except ValueError as exc:
        print(f"canoncheck: {exc}", file=sys.stderr)
        return 2

    if subcmd in {"list", "doctor"}:
        cli_argv = [subcmd, "-c", str(cfg_path)]
        if getattr(args, "json", False):
            cli_argv.append("--json")
        return core_main(cli_argv)

    if subcmd == "diff":
        cli_argv = ["diff", "-c", str(cfg_path)]
        for f in getattr(args, "fact", None) or []:
            cli_argv.extend(["--fact", f])
        for s in getattr(args, "store", None) or []:
            cli_argv.extend(["--store", s])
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

    cli_argv = ["run", "-c", str(cfg_path)]
    for f in getattr(args, "fact", None) or []:
        cli_argv.extend(["--fact", f])
    for s in getattr(args, "store", None) or []:
        cli_argv.extend(["--store", s])
    if getattr(args, "quiet", False):
        cli_argv.append("--quiet")
    if getattr(args, "verbose", False):
        cli_argv.append("--verbose")
    if getattr(args, "json", False):
        cli_argv.append("--json")
    if getattr(args, "monitor", False):
        cli_argv.append("--monitor")
    return core_main(cli_argv)
