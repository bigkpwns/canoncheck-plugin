"""canoncheck Hermes Agent plugin registration."""

from __future__ import annotations

import logging
from pathlib import Path

from . import cli, schemas, slash, tools

logger = logging.getLogger(__name__)

__version__ = "0.2.1"
PLUGIN_NAME = "canoncheck"
SKILL_NAME = "canoncheck"
# Kept <= 60 chars for Hermes skill listing limits.
SKILL_DESCRIPTION = "Audit and reconcile live-state vs. knowledge-store drift."
_REPO_SKILL_MD = Path(__file__).resolve().parent.parent / "skills" / SKILL_NAME / "SKILL.md"
_PKG_SKILL_MD = Path(__file__).resolve().parent / "skills" / SKILL_NAME / "SKILL.md"
SKILL_MD = _REPO_SKILL_MD if _REPO_SKILL_MD.is_file() else _PKG_SKILL_MD


def register(ctx) -> None:
    """Register read-only tools, /canoncheck slash command, CLI, and bundled skill.

    Performs zero file/network I/O at load time so gateway startup stays well under
    Hermes's load_timeout_seconds.
    """
    ctx.register_tool(
        name="canoncheck_run",
        toolset=PLUGIN_NAME,
        schema=schemas.RUN_SCHEMA,
        handler=tools.handle_run,
    )
    ctx.register_tool(
        name="canoncheck_verify_retire",
        toolset=PLUGIN_NAME,
        schema=schemas.VERIFY_RETIRE_SCHEMA,
        handler=tools.handle_verify_retire,
    )
    ctx.register_tool(
        name="canoncheck_doctor",
        toolset=PLUGIN_NAME,
        schema=schemas.DOCTOR_SCHEMA,
        handler=tools.handle_doctor,
    )
    ctx.register_tool(
        name="canoncheck_pending",
        toolset=PLUGIN_NAME,
        schema=schemas.PENDING_SCHEMA,
        handler=tools.handle_pending,
    )
    ctx.register_command(
        "canoncheck",
        slash.make_handler(ctx),
        description="Run 0-token canoncheck drift audit, pending memory vetting, ack, or reconcile",
        args_hint="[verbose | diff | list | doctor | pending [review] | json | reconcile | ack <id> <Nd> | verify <id> | help]",
    )
    ctx.register_cli_command(
        name="canoncheck",
        help="0-token drift auditor between live state and knowledge stores",
        setup_fn=cli.setup_parser,
        handler_fn=cli.handle,
        description=(
            "Run deterministic drift checks across Obsidian, SKILL.md, flat memory, "
            "OpenViking, and staged pending memory batches: "
            "`hermes canoncheck {run,diff,list,doctor,pending,verify-retire,suggest,init,setup-cron}`."
        ),
    )
    if SKILL_MD.is_file():
        try:
            ctx.register_skill(
                name=SKILL_NAME,
                path=SKILL_MD,
                description=SKILL_DESCRIPTION,
            )
        except Exception as exc:
            logger.warning(
                "canoncheck: could not register skill %s (%s); tools and commands remain active.",
                SKILL_NAME,
                exc,
            )
