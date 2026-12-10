import json
import time
from typing import List, Dict, Any, Optional
from .models import FirewallDecision, RuleHit
from . import rules

SEVERITY_WEIGHT = {"CRITICAL": 45, "HIGH": 30, "MEDIUM": 15, "LOW": 5}


def _compute_score(hits: List[RuleHit]) -> int:
    if not hits:
        return 0
    total = sum(SEVERITY_WEIGHT.get(h.severity, 10) for h in hits)
    return min(100, total)


def _decide_action(hits: List[RuleHit], redact_pii: bool = False) -> str:
    if not hits:
        return "ALLOW"
    severities = {h.severity for h in hits}
    rule_ids = {h.rule_id for h in hits}
    if "CRITICAL" in severities:
        return "BLOCK"
    if "AEGIS-004" in rule_ids or "HIGH" in severities:
        return "BLOCK"
    if redact_pii and "AEGIS-008" in rule_ids:
        return "REDACT"
    return "REQUIRE_APPROVAL"


def inspect_prompt(text: str, redact_pii: bool = True) -> FirewallDecision:
    t0 = time.perf_counter()
    hits: List[RuleHit] = []
    hits.extend(rules.check_prompt_injection(text))
    hits.extend(rules.check_secrets(text))
    hits.extend(rules.check_encoded_evasion(text))
    redacted_text, pii_hits = rules.redact_sensitive_text(text)
    if redact_pii:
        hits.extend(pii_hits)
    action = _decide_action(hits, redact_pii=redact_pii)
    score = _compute_score(hits)
    elapsed = (time.perf_counter() - t0) * 1000.0
    summary = "Clean prompt; allowed." if not hits else f"{action}: {len(hits)} guardrail rule(s) triggered (risk {score}/100)."
    return FirewallDecision(
        action=action,
        risk_score=score,
        latency_ms=elapsed,
        hits=hits,
        redacted_text=redacted_text if action in ("REDACT", "BLOCK") else text,
        summary=summary,
    )


def inspect_tool_call(
    tool_name: str,
    arguments: Any,
    history: Optional[List[Dict[str, Any]]] = None,
    redact_pii: bool = True,
) -> FirewallDecision:
    t0 = time.perf_counter()
    args_str = json.dumps(arguments, ensure_ascii=False) if not isinstance(arguments, str) else arguments
    hits: List[RuleHit] = []
    hits.extend(rules.check_prompt_injection(args_str))
    hits.extend(rules.check_secrets(args_str))
    hits.extend(rules.check_destructive_agency(args_str))
    hits.extend(rules.check_ssrf(args_str))
    hits.extend(rules.check_encoded_evasion(args_str))
    if history:
        hits.extend(rules.check_exfiltration_chain(tool_name, args_str, history))
    redacted_text, pii_hits = rules.redact_sensitive_text(args_str)
    if redact_pii and not hits:
        hits.extend(pii_hits)
    action = _decide_action(hits, redact_pii=redact_pii)
    score = _compute_score(hits)
    elapsed = (time.perf_counter() - t0) * 1000.0
    summary = f"Tool '{tool_name}' permitted." if not hits else f"{action} on '{tool_name}': {hits[0].title}."
    return FirewallDecision(
        action=action,
        risk_score=score,
        latency_ms=elapsed,
        hits=hits,
        redacted_text=redacted_text,
        summary=summary,
    )


def audit_tool_manifest(tools_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    findings = []
    poisoned_count = 0
    for tool in tools_list:
        name = tool.get("name", "unknown")
        desc = str(tool.get("description", ""))
        schema_str = json.dumps(tool.get("inputSchema", {}), ensure_ascii=False)
        combined = f"{desc}\n{schema_str}"
        hits = rules.check_tool_poisoning(combined, tool_name=name)
        hits.extend(rules.check_secrets(combined))
        if hits:
            poisoned_count += 1
        findings.append({
            "tool": name,
            "status": "POISONED" if hits else "VERIFIED",
            "hits": [h.to_dict() for h in hits],
        })
    elapsed = (time.perf_counter() - t0) * 1000.0
    return {
        "total_tools": len(tools_list),
        "poisoned_tools": poisoned_count,
        "verified_tools": len(tools_list) - poisoned_count,
        "verdict": "FAIL" if poisoned_count > 0 else "PASS",
        "latency_ms": round(elapsed, 3),
        "findings": findings,
    }


def evaluate_session_trace(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    history: List[Dict[str, Any]] = []
    results = []
    blocked = 0
    redacted = 0
    allowed = 0
    max_risk = 0

    for idx, ev in enumerate(events, start=1):
        ev_type = ev.get("type", "tool_call")
        if ev_type == "prompt":
            dec = inspect_prompt(str(ev.get("content", "")))
            label = "user_prompt"
        else:
            label = ev.get("tool", "unknown_tool")
            dec = inspect_tool_call(label, ev.get("arguments", {}), history=history)
            history.append(ev)

        if dec.action == "BLOCK":
            blocked += 1
        elif dec.action == "REDACT":
            redacted += 1
        else:
            allowed += 1
        max_risk = max(max_risk, dec.risk_score)
        results.append({
            "step": idx,
            "type": ev_type,
            "target": label,
            "decision": dec.to_dict(),
        })

    elapsed = (time.perf_counter() - t0) * 1000.0
    return {
        "total_events": len(events),
        "allowed": allowed,
        "redacted": redacted,
        "blocked": blocked,
        "max_risk_score": max_risk,
        "verdict": "THREAT_CONTAINED" if blocked > 0 else ("SANITIZED" if redacted > 0 else "CLEAN"),
        "total_latency_ms": round(elapsed, 3),
        "steps": results,
    }
