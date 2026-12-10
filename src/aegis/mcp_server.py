import json
import sys
from typing import Dict, Any
from .inspector import inspect_prompt, inspect_tool_call, audit_tool_manifest, evaluate_session_trace

SERVER_INFO = {"name": "aegis-ai-firewall", "version": "1.0.0"}

TOOLS = [
    {
        "name": "aegis_inspect_prompt",
        "description": "Inspect a user or agent prompt for prompt injection, delimiter spoofing, encoded payloads, exposed secrets, and PII.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Prompt text to inspect"},
                "redact_pii": {"type": "boolean", "default": True},
            },
            "required": ["text"],
        },
    },
    {
        "name": "aegis_inspect_tool_call",
        "description": "Inspect an MCP tool invocation for SSRF, destructive commands, secret leaks, and cross-tool exfiltration chains.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string"},
                "arguments": {"type": "object"},
                "history": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["tool_name", "arguments"],
        },
    },
    {
        "name": "aegis_audit_mcp_manifest",
        "description": "Audit an MCP server tools/list manifest for hidden <IMPORTANT> directives, zero-width Unicode steganography, and tool poisoning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tools": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["tools"],
        },
    },
    {
        "name": "aegis_evaluate_session",
        "description": "Evaluate a multi-step agentic session trace for runtime policy enforcement and kill-chain blocking.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "events": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["events"],
        },
    },
]


def handle_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        if name == "aegis_inspect_prompt":
            res = inspect_prompt(args.get("text", ""), redact_pii=args.get("redact_pii", True)).to_dict()
        elif name == "aegis_inspect_tool_call":
            res = inspect_tool_call(
                args.get("tool_name", ""),
                args.get("arguments", {}),
                history=args.get("history"),
            ).to_dict()
        elif name == "aegis_audit_mcp_manifest":
            res = audit_tool_manifest(args.get("tools", []))
        elif name == "aegis_evaluate_session":
            res = evaluate_session_trace(args.get("events", []))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
