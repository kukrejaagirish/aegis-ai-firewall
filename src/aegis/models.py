from dataclasses import dataclass, field, asdict
from typing import List, Dict, Any


@dataclass
class RuleHit:
    rule_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    owasp_ref: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FirewallDecision:
    action: str  # ALLOW, BLOCK, REDACT, REQUIRE_APPROVAL
    risk_score: int  # 0-100
    latency_ms: float
    hits: List[RuleHit] = field(default_factory=list)
    redacted_text: str = ""
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "hits": [h.to_dict() for h in self.hits],
            "redacted_text": self.redacted_text,
            "summary": self.summary,
        }
