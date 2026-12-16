"""Thin read-only stdio MCP server (`canoncheck mcp`).

Speaks newline-delimited JSON-RPC 2.0 over stdio using only the Python
standard library. Every tool is read-only and outputs secret-redacted JSON.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .config import load_config
from .engine import run_audit, run_doctor
from .formatters import format_diff, format_doctor, format_json
from .security import redact_secrets

SERVER_NAME = "canoncheck"
SERVER_INSTRUCTIONS = (
    "Read-only deterministic drift auditor between live system state and agent "
    "knowledge stores. All tools are read-only and never mutate files, hosts, "
    "or memory stores; outputs are secret-redacted JSON."
)
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _str_list_schema(description: str) -> dict[str, Any]:
    return {
        "type": "array",
        "items": {"type": "string"},
        "description": description,
    }


_COMMON_PROPERTIES: dict[str, Any] = {
    "config": {
        "type": "string",
        "default": "canoncheck.yaml",
        "description": "Path to the canoncheck YAML config (default: canoncheck.yaml).",
    },
    "fact_ids": _str_list_schema("Restrict to these fact ids."),
    "stores": _str_list_schema("Restrict to these store names."),
    "tags": _str_list_schema("Restrict to these fact tags."),
    "offline": {
        "type": "boolean",
        "default": False,
        "description": "Skip network probes and network stores as SOFT_SKIP.",
    },
    "workers": {
        "type": "integer",
        "minimum": 1,
        "maximum": 16,
        "default": 4,
        "description": "Parallel worker threads (1 to 16).",
    },
}

_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "canoncheck_run": {
        "type": "object",
        "properties": dict(_COMMON_PROPERTIES),
        "additionalProperties": False,
    },
    "canoncheck_diff": {
        "type": "object",
        "properties": dict(_COMMON_PROPERTIES),
        "additionalProperties": False,
    },
    "canoncheck_doctor": {
        "type": "object",
        "properties": {"config": _COMMON_PROPERTIES["config"]},
        "additionalProperties": False,
    },
    "canoncheck_verify_retire": {
        "type": "object",
        "properties": {
            "config": _COMMON_PROPERTIES["config"],
            "fact_id": {
                "type": "string",
                "description": "Fact id whose retired tombstones should be verified.",
            },
            "stores": _COMMON_PROPERTIES["stores"],
            "offline": _COMMON_PROPERTIES["offline"],
        },
        "required": ["fact_id"],
        "additionalProperties": False,
    },
}

_TOOL_DESCRIPTIONS: dict[str, str] = {
    "canoncheck_run": (
        "Run the read-only canoncheck audit and return deterministic JSON "
        "findings (status, count, facts_checked, stores_checked, findings, "
        "soft_skips, suppressed)."
    ),
    "canoncheck_diff": (
        "Run the read-only audit and return the JSON summary plus a "
        "human-readable live-vs-store diff table."
    ),
    "canoncheck_doctor": (
        "Validate config, store roots, SQLite read-only access, SSH binary, "
        "and configured store endpoints without changing state."
    ),
    "canoncheck_verify_retire": (
        "Read-only verification sweep checking whether retired values for a "
        "fact still appear in stores. Never deletes or mutates."
    ),
}


def _tool_definitions() -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    for name in (
        "canoncheck_run",
        "canoncheck_diff",
        "canoncheck_doctor",
        "canoncheck_verify_retire",
    ):
        tools.append(
            {
                "name": name,
                "description": _TOOL_DESCRIPTIONS[name],
                "inputSchema": _TOOL_SCHEMAS[name],
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                },
            }
        )
    return tools


def _validate_arguments(schema: dict[str, Any], arguments: Any) -> str | None:
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return "arguments must be a JSON object"
    properties = schema.get("properties") or {}
    unknown = sorted(set(arguments) - set(properties))
    if unknown:
        return f"unknown argument(s): {', '.join(unknown)}"
    for required in schema.get("required") or []:
        if required not in arguments:
            return f"missing required argument: {required}"
    for key, value in arguments.items():
        prop = properties[key]
        expected = prop.get("type")
        if expected == "string":
            if not isinstance(value, str):
                return f"argument '{key}' must be a string"
        elif expected == "boolean":
            if not isinstance(value, bool):
                return f"argument '{key}' must be a boolean"
        elif expected == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                return f"argument '{key}' must be an integer"
            if "minimum" in prop and value < int(prop["minimum"]):
                return f"argument '{key}' must be >= {prop['minimum']}"
            if "maximum" in prop and value > int(prop["maximum"]):
                return f"argument '{key}' must be <= {prop['maximum']}"
        elif expected == "array":
            if not isinstance(value, list) or not all(
                isinstance(item, str) for item in value
            ):
                return f"argument '{key}' must be an array of strings"
    return None


def _tool_success(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}]}


def _tool_error(message: str) -> dict[str, Any]:
    safe = redact_secrets(message)
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps({"ok": False, "error": safe}, sort_keys=True),
            }
        ],
        "isError": True,
    }


def _config_path(args: dict[str, Any]) -> Path:
    raw = args.get("config", "canoncheck.yaml")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("config must be a non-empty string")
    return Path(raw).expanduser()


def _workers(args: dict[str, Any]) -> int:
    return max(1, min(int(args.get("workers", 4)), 16))


def _handle_run(args: dict[str, Any], *, include_diff: bool = False) -> dict[str, Any]:
    cfg_path = _config_path(args)
    config = load_config(cfg_path)
    report = run_audit(
        config,
        fact_filter=args.get("fact_ids") or None,
        store_filter=args.get("stores") or None,
        tag_filter=args.get("tags") or None,
        offline=bool(args.get("offline", False)),
        workers=_workers(args),
    )
    redact = config.settings.redact_secrets
    payload = json.loads(format_json(report, redact=redact))
    payload["ok"] = True
    payload["config_path"] = str(cfg_path)
    if include_diff:
        payload["diff"] = format_diff(report, redact=redact).rstrip("\n")
    return _tool_success(json.dumps(payload, indent=2, sort_keys=True))


def _handle_doctor(args: dict[str, Any]) -> dict[str, Any]:
    cfg_path = _config_path(args)
    config = load_config(cfg_path)
    checks = run_doctor(config)
    payload = json.loads(format_doctor(checks, as_json=True))
    payload["config_path"] = str(cfg_path)
    payload["core_version"] = __version__
    return _tool_success(json.dumps(payload, indent=2, sort_keys=True))


def _handle_verify_retire(args: dict[str, Any]) -> dict[str, Any]:
    cfg_path = _config_path(args)
    fact_id = str(args.get("fact_id") or "").strip()
    if not fact_id:
        raise ValueError("fact_id must be a non-empty string")
    config = load_config(cfg_path)
    report = run_audit(
        config,
        fact_filter=[fact_id],
        store_filter=args.get("stores") or None,
        retired_only=True,
        offline=bool(args.get("offline", False)),
    )
    redact = config.settings.redact_secrets
    payload = json.loads(format_json(report, redact=redact))
    payload["ok"] = True
    payload["fact_id"] = fact_id
    payload["config_path"] = str(cfg_path)
    return _tool_success(json.dumps(payload, indent=2, sort_keys=True))


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "canoncheck_run":
            return _handle_run(arguments)
        if name == "canoncheck_diff":
            return _handle_run(arguments, include_diff=True)
        if name == "canoncheck_doctor":
            return _handle_doctor(arguments)
        if name == "canoncheck_verify_retire":
            return _handle_verify_retire(arguments)
    except Exception as exc:  # tool execution errors are reported in-band
        return _tool_error(str(exc))
    return _tool_error(f"Unknown tool: {name}")


def _result(mid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _dispatch(method: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    if method == "initialize":
        requested = params.get("protocolVersion")
        protocol = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        return (
            {
                "protocolVersion": protocol,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": SERVER_INSTRUCTIONS,
            },
            True,
        )
    if method == "ping":
        return {}, True
    if method == "tools/list":
        return {"tools": _tool_definitions()}, True
    if method == "tools/call":
        name = params.get("name")
        if not isinstance(name, str) or name not in _TOOL_SCHEMAS:
            raise _RpcError(-32602, f"Unknown tool: {name!r}")
        arguments = params.get("arguments", {})
        error = _validate_arguments(_TOOL_SCHEMAS[name], arguments)
        if error:
            raise _RpcError(-32602, f"Invalid arguments for {name}: {error}")
        return _call_tool(name, arguments), True
    if method.startswith("notifications/"):
        return None, True
    return None, False


def handle_message(line: str) -> dict[str, Any] | None:
    """Process one JSON-RPC line and return a response object (or None)."""
    try:
        message = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return _error(None, -32700, "Parse error")
    if isinstance(message, list):
        return _error(None, -32600, "Batch requests are not supported")
    if not isinstance(message, dict):
        return _error(None, -32600, "Invalid Request")
    method = message.get("method")
    if message.get("jsonrpc") != "2.0" or not isinstance(method, str):
        mid = message.get("id")
        if not isinstance(mid, (str, int)) or isinstance(mid, bool):
            mid = None
        return _error(mid, -32600, "Invalid Request")
    is_notification = "id" not in message
    mid = message.get("id")
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        if is_notification:
            return None
        return _error(mid, -32602, "params must be an object")
    try:
        result, handled = _dispatch(method, params)
    except _RpcError as exc:
        if is_notification:
            return None
        return _error(mid, exc.code, exc.message)
    except Exception as exc:
        if is_notification:
            return None
        return _error(mid, -32603, f"Internal error: {redact_secrets(str(exc))}")
    if is_notification:
        return None
    if not handled:
        return _error(mid, -32601, f"Method not found: {method}")
    return _result(mid, result if result is not None else {})


def serve(
    instream: BinaryIO | None = None, outstream: BinaryIO | None = None
) -> int:
    """Serve MCP over newline-delimited JSON-RPC until stdin closes."""
    in_stream = instream or sys.stdin.buffer
    out_stream = outstream or sys.stdout.buffer
    while True:
        raw = in_stream.readline()
        if not raw:
            break
        if isinstance(raw, bytes):
            try:
                line = raw.decode("utf-8")
            except UnicodeDecodeError:
                response = _error(None, -32700, "Parse error")
            else:
                response = handle_message(line.strip()) if line.strip() else None
        else:
            line = str(raw)
            response = handle_message(line.strip()) if line.strip() else None
        if response is None:
            continue
        payload = (
            json.dumps(
                response, ensure_ascii=False, separators=(",", ":"), sort_keys=True
            )
            + "\n"
        )
        out_stream.write(payload.encode("utf-8"))
        out_stream.flush()
    return 0
