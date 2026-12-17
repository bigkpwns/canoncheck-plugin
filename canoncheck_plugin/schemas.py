"""Model-facing tool schemas for the canoncheck Hermes plugin."""

from __future__ import annotations

RUN_SCHEMA = {
    "name": "canoncheck_run",
    "description": (
        "Run a read-only, 0-token drift audit comparing live system probes against "
        "configured knowledge stores (Obsidian/Markdown, SKILL.md, flat memory, OpenViking). "
        "Returns a deterministic JSON reconciliation manifest with findings, retire_uris, "
        "soft_skips, and verify_commands."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "config": {
                "type": "string",
                "description": (
                    "Optional path to canoncheck YAML config. Omit to use the active "
                    "Hermes profile's configured config_path."
                ),
            },
            "fact_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional list of fact IDs to restrict the audit.",
            },
            "stores": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional list of store names to restrict the audit.",
            },
            "tags": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional list of fact tags to restrict the audit.",
            },
            "offline": {
                "type": "boolean",
                "description": "Skip network probes and stores as SOFT_SKIP when true.",
            },
            "workers": {
                "type": "integer",
                "description": "Parallel worker threads (default 4, capped at 16).",
            },
        },
        "required": [],
    },
}

VERIFY_RETIRE_SCHEMA = {
    "name": "canoncheck_verify_retire",
    "description": (
        "Read-only verification sweep checking whether retired/superseded tombstone values "
        "for a specific fact_id still linger in configured knowledge stores (including "
        "OpenViking). Does not modify or delete any files or memories."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "fact_id": {
                "type": "string",
                "description": "Fact ID whose retired values should be swept.",
            },
            "config": {
                "type": "string",
                "description": "Optional path to canoncheck YAML config.",
            },
            "stores": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional list of store names to restrict the sweep.",
            },
        },
        "required": ["fact_id"],
    },
}

DOCTOR_SCHEMA = {
    "name": "canoncheck_doctor",
    "description": (
        "Read-only health check for canoncheck configuration, store paths, OpenViking "
        "connectivity, and SSH binary resolution. Returns structured JSON status with "
        "zero modifications."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "config": {
                "type": "string",
                "description": "Optional path to canoncheck YAML config.",
            },
        },
        "required": [],
    },
}

PENDING_SCHEMA = {
    "name": "canoncheck_pending",
    "description": (
        "Read-only pre-approval audit of staged Hermes background-review memory batches "
        "($HERMES_HOME/pending/memory/*.json). Simulates each batch in RAM against live "
        "MEMORY.md/USER.md and canoncheck.yaml to flag stale/missing entry pins, cross-batch "
        "pin conflicts, resurrected retired tombstones, and simulated drift before approval."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "config": {
                "type": "string",
                "description": "Optional path to canoncheck YAML config.",
            },
            "offline": {
                "type": "boolean",
                "description": "Skip network probes when simulating flat_memory facts (default false).",
            },
        },
        "required": [],
    },
}
