from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .config import load_config, validate_config
from .engine import load_acks_file, run_audit, run_doctor, write_receipt
from .formatters import (
    format_antigravity,
    format_diff,
    format_doctor,
    format_github,
    format_json,
    format_list,
    format_sarif,
    format_text,
)
from .models import CanonCheckError
from .suggest import suggest_config

_STARTER_CONFIG = """version: 1

settings:
  exclude_paths:
    - "**/40_Archive/**"
    - "**/Retired/**"
    - "**/.obsidian/**"
    - "**/.git/**"
  exclude_sections:
    - History
    - Changelog
    - Archive
    - Pre-Migration
    - Retired
  deny_path_substrings:
    - OneDrive
  redact_secrets: true
  default_timeout_seconds: 5

stores:
  obsidian:
    type: markdown
    root: "./docs"
    ttl_days_default: 30
    audit_ttl: false
  skills:
    type: skills
    root: "./skills"
    check_broken_refs: true
  memory:
    type: flat_memory
    files:
      - "./MEMORY.md"
  # openviking:
  #   type: openviking
  #   config_path: "~/.openviking/ovcli.conf"
  #   limit: 10
  #   score_threshold: 0.15
  #   reachability: soft

facts:
  - id: service.endpoint
    description: "Verify primary service endpoint matches docs and memory"
    probe:
      type: static
      value: "http://127.0.0.1:8080"
    stores:
      - store: obsidian
        file: "Architecture.md"
        expect_present: true
        max_age_days: 30
      - store: memory
        expect_present: true
    retired:
      - value: "old-host.lan:8080"
        reason: "Migrated to localhost"
        sweep_stores: ["obsidian", "skills", "memory"]
"""


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", newline="\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="canoncheck",
        description="0-token drift auditor between live system state and knowledge stores.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run live probes and knowledge-store drift checks")
    run_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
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
    run_p.add_argument(
        "--receipt",
        default=None,
        help="Write a SHA-256-hashed timestamped compliance receipt JSON to this path",
    )
    run_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing on clean run")
    run_p.add_argument("-v", "--verbose", action="store_true", help="Include summary, skips, and suppressed")
    run_p.add_argument("--json", action="store_true", help="Shorthand for --format json")
    run_p.add_argument(
        "--format",
        choices=["text", "json", "github", "sarif", "antigravity"],
        default="text",
        help="Output format (default: text; 'antigravity' emits SessionStart hook JSON only on drift)",
    )
    run_p.add_argument(
        "--state",
        default=None,
        help="Optional local JSON state file for min_consecutive_failures flapping debounce",
    )
    run_p.add_argument(
        "--acks",
        default=None,
        help="Optional JSON file of time-boxed risk acceptances (e.g., canoncheck-acks.json)",
    )
    run_p.add_argument(
        "--monitor",
        action="store_true",
        help="Exit 0 even on drift (for hash-gated monitor_script cron wrappers)",
    )

    ret_p = sub.add_parser(
        "verify-retire", help="Sweep only retired tombstones for a specific fact id"
    )
    ret_p.add_argument("fact_id", help="Fact id whose retired values should be swept")
    ret_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
    ret_p.add_argument("--store", action="append", default=[], help="Restrict to store name")
    ret_p.add_argument("--offline", action="store_true", help="Skip network stores")
    ret_p.add_argument("-q", "--quiet", action="store_true", help="Emit nothing when clean")
    ret_p.add_argument("--json", action="store_true", help="Emit JSON output")

    diff_p = sub.add_parser("diff", help="Render a human-readable live vs. store status table")
    diff_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
    diff_p.add_argument("--fact", action="append", default=[], help="Restrict to fact id (repeatable)")
    diff_p.add_argument("--store", action="append", default=[], help="Restrict to store name (repeatable)")
    diff_p.add_argument("--tag", action="append", default=[], help="Restrict to fact tag (repeatable)")
    diff_p.add_argument("--workers", type=int, default=4, help="Parallel worker threads (default: 4)")
    diff_p.add_argument("--offline", action="store_true", help="Skip network probes/stores as SOFT_SKIP")
    diff_p.add_argument("--acks", default=None, help="Optional JSON file of time-boxed risk acceptances")

    list_p = sub.add_parser("list", help="List configured stores, facts, probes, and tombstones")
    list_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
    list_p.add_argument("--tag", action="append", default=[], help="Restrict to fact tag (repeatable)")
    list_p.add_argument("--json", action="store_true", help="Emit JSON output")

    val_p = sub.add_parser("validate", help="Static zero-I/O config, regex, and schema preflight check")
    val_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
    val_p.add_argument("--json", action="store_true", help="Emit JSON output")

    doc_p = sub.add_parser("doctor", help="Validate config, store roots, SSH binary, and OpenViking status")
    doc_p.add_argument("-c", "--config", default="canoncheck.yaml", help="Path to YAML config")
    doc_p.add_argument("--json", action="store_true", help="Emit JSON output")

    sug_p = sub.add_parser("suggest", help="Scan a docs/vault directory and emit starter YAML assertions")
    sug_p.add_argument("directory", help="Directory to scan read-only")
    sug_p.add_argument("-o", "--output", default=None, help="Optional file path to write YAML")
    sug_p.add_argument("--force", action="store_true", help="Overwrite existing output file")

    init_p = sub.add_parser("init", help="Write a starter canoncheck.yaml")
    init_p.add_argument("-o", "--output", default="canoncheck.yaml", help="Destination YAML path")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing file")
    init_p.add_argument(
        "--repo",
        action="store_true",
        help="Scan manifests and agent instruction files in cwd for a repo-aware starter",
    )

    mcp_p = sub.add_parser(
        "mcp", help="Run a read-only stdio Model Context Protocol (MCP) server"
    )
    mcp_p.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        from .mcp import serve

        return serve()

    if args.command == "init":
        dest = Path(args.output)
        if dest.exists() and not args.force:
            print(f"canoncheck: '{dest}' already exists (pass --force to overwrite)", file=sys.stderr)
            return 2
        if args.repo:
            from .init_repo import generate_repo_config

            try:
                content = generate_repo_config(Path.cwd())
            except (CanonCheckError, ValueError) as exc:
                print(f"canoncheck: {exc}", file=sys.stderr)
                return 2
        else:
            content = _STARTER_CONFIG
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8", newline="\n")
        print(f"Wrote starter config to {dest}")
        return 0

    if args.command == "suggest":
        try:
            suggested = suggest_config(args.directory)
        except (CanonCheckError, ValueError) as exc:
            print(f"canoncheck: {exc}", file=sys.stderr)
            return 2
        if args.output:
            dest = Path(args.output)
            if dest.exists() and not args.force:
                print(f"canoncheck: '{dest}' already exists (pass --force to overwrite)", file=sys.stderr)
                return 2
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(suggested, encoding="utf-8", newline="\n")
            print(f"Wrote suggested config to {dest}")
        else:
            sys.stdout.write(suggested)
        return 0

    try:
        config = load_config(args.config)
        if args.command == "validate":
            import json as _json

            errs = validate_config(config)
            if args.json:
                sys.stdout.write(
                    _json.dumps(
                        {
                            "ok": len(errs) == 0,
                            "stores": len(config.stores),
                            "facts": len(config.facts),
                            "errors": errs,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n"
                )
            elif not errs:
                sys.stdout.write(
                    f"CONFIG_OK ({len(config.stores)} stores, {len(config.facts)} facts)\n"
                )
            else:
                sys.stdout.write(f"CONFIG_INVALID count={len(errs)}\n")
                for e in errs:
                    sys.stdout.write(f"- {e}\n")
            return 0 if not errs else 2
        if args.command == "list":
            sys.stdout.write(
                format_list(config, as_json=bool(args.json), tag_filter=args.tag or None)
            )
            return 0
        if args.command == "doctor":
            checks = run_doctor(config)
            sys.stdout.write(format_doctor(checks, as_json=bool(args.json)))
            return 0 if all(c.ok for c in checks) else 1
        if args.command == "diff":
            extra_acks = load_acks_file(Path(args.acks).expanduser()) if args.acks else None
            report = run_audit(
                config,
                fact_filter=args.fact or None,
                store_filter=args.store or None,
                tag_filter=args.tag or None,
                offline=bool(args.offline),
                workers=int(args.workers),
                extra_acks=extra_acks,
            )
            sys.stdout.write(format_diff(report, redact=config.settings.redact_secrets))
            return 0 if not report.has_failure("error") else 1
        if args.command == "verify-retire":
            report = run_audit(
                config,
                fact_filter=[args.fact_id],
                store_filter=args.store or None,
                retired_only=True,
                offline=bool(args.offline),
            )
            monitor_mode = False
            verbose = False
            fmt = "json" if args.json else "text"
            fail_on = "info"
        else:
            state_path = Path(args.state).expanduser() if args.state else None
            extra_acks = load_acks_file(Path(args.acks).expanduser()) if args.acks else None
            report = run_audit(
                config,
                fact_filter=args.fact or None,
                store_filter=args.store or None,
                tag_filter=args.tag or None,
                offline=bool(args.offline),
                workers=int(args.workers),
                state_path=state_path,
                extra_acks=extra_acks,
            )
            if args.receipt:
                write_receipt(config, report, Path(args.receipt).expanduser())
            monitor_mode = bool(args.monitor)
            verbose = bool(args.verbose)
            fmt = "json" if args.json else str(args.format)
            fail_on = str(args.fail_on)
    except CanonCheckError as exc:
        print(f"canoncheck: {exc}", file=sys.stderr)
        return 2

    redact = config.settings.redact_secrets
    if fmt == "json":
        sys.stdout.write(format_json(report, redact=redact))
    elif fmt == "github":
        sys.stdout.write(format_github(report, redact=redact))
    elif fmt == "sarif":
        sys.stdout.write(format_sarif(report, redact=redact))
    elif fmt == "antigravity":
        sys.stdout.write(format_antigravity(report, redact=redact))
    else:
        sys.stdout.write(
            format_text(
                report,
                quiet=bool(args.quiet),
                verbose=verbose,
                redact=redact,
            )
        )

    if monitor_mode or not report.has_failure(fail_on):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
