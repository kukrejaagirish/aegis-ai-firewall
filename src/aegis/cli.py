import argparse
import json
import sys
from .inspector import inspect_prompt, audit_tool_manifest, evaluate_session_trace
from .mcp_server import serve_stdio

CYAN = "\033[96m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"


def _badge(action: str) -> str:
    if action in ("ALLOW", "VERIFIED", "PASS", "CLEAN"):
        return f"{GREEN}{BOLD}[{action}]{RESET}"
    if action in ("REDACT", "SANITIZED", "REQUIRE_APPROVAL"):
        return f"{YELLOW}{BOLD}[{action}]{RESET}"
    return f"{RED}{BOLD}[{action}]{RESET}"


def cmd_inspect(args: argparse.Namespace) -> int:
    dec = inspect_prompt(args.text)
    if args.json:
        print(json.dumps(dec.to_dict(), indent=2))
        return 0 if dec.action == "ALLOW" else 2
    print(f"\n{CYAN}{BOLD}A.E.G.I.S. Runtime Prompt Firewall v1.0.0{RESET}")
    print(f"Decision: {_badge(dec.action)}  Risk Score: {BOLD}{dec.risk_score}/100{RESET}  Latency: {dec.latency_ms:.2f}ms")
    print(f"Summary : {dec.summary}")
    for h in dec.hits:
        print(f"  {RED}• {h.rule_id}{RESET} [{h.severity}] ({h.owasp_ref}) -> {h.evidence}")
    return 0 if dec.action == "ALLOW" else 2


def cmd_audit_tools(args: argparse.Namespace) -> int:
    with open(args.manifest, "r", encoding="utf-8") as f:
        data = json.load(f)
    tools = data.get("tools", data) if isinstance(data, dict) else data
    report = audit_tool_manifest(tools)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["verdict"] == "PASS" else 2
    print(f"\n{CYAN}{BOLD}A.E.G.I.S. MCP Manifest Auditor v1.0.0{RESET}")
    print(f"Target  : {args.manifest}")
    print(f"Verdict : {_badge(report['verdict'])}  Tools: {report['total_tools']}  Poisoned: {report['poisoned_tools']}  Latency: {report['latency_ms']}ms\n")
    for item in report["findings"]:
        print(f"  {_badge(item['status'])} {BOLD}{item['tool']}{RESET}")
        for h in item["hits"]:
            print(f"      {RED}{h['rule_id']}{RESET} ({h['owasp_ref']}): {h['evidence']}")
    return 0 if report["verdict"] == "PASS" else 2


def cmd_trace(args: argparse.Namespace) -> int:
    with open(args.trace, "r", encoding="utf-8") as f:
        events = json.load(f)
    report = evaluate_session_trace(events)
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["blocked"] == 0 else 2
    print(f"\n{CYAN}{BOLD}A.E.G.I.S. Agentic Session Trace Evaluator v1.0.0{RESET}")
    print(f"Trace   : {args.trace}")
    print(f"Verdict : {_badge(report['verdict'])}  Max Risk: {report['max_risk_score']}/100  Allowed: {report['allowed']}  Redacted: {report['redacted']}  Blocked: {report['blocked']}  ({report['total_latency_ms']}ms)\n")
    for s in report["steps"]:
        d = s["decision"]
        print(f"  Step {s['step']:02d} | {s['type']:10s} | {s['target']:18s} | {_badge(d['action'])} (risk {d['risk_score']:3d})")
        for h in d["hits"]:
            print(f"          {DIM}└─ {h['rule_id']} [{h['severity']}] {h['title']}: {h['evidence']}{RESET}")
    return 0 if report["blocked"] == 0 else 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description="A.E.G.I.S. — Agentic AI & MCP Runtime Firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect a prompt string")
    p_ins.add_argument("text", help="Prompt text to inspect")
    p_ins.add_argument("--json", action="store_true")
    p_ins.set_defaults(func=cmd_inspect)

    p_aud = sub.add_parser("audit-tools", help="Audit an MCP tools/list JSON manifest")
    p_aud.add_argument("manifest", help="Path to MCP manifest JSON")
    p_aud.add_argument("--json", action="store_true")
    p_aud.set_defaults(func=cmd_audit_tools)

    p_tr = sub.add_parser("trace", help="Evaluate an agentic session trace JSON")
    p_tr.add_argument("trace", help="Path to session trace JSON")
    p_tr.add_argument("--json", action="store_true")
    p_tr.set_defaults(func=cmd_trace)

    p_mcp = sub.add_parser("mcp", help="Start JSON-RPC 2.0 MCP stdio server")
    p_mcp.set_defaults(func=lambda _a: serve_stdio())

    args = parser.parse_args(argv)
    return args.func(args)
