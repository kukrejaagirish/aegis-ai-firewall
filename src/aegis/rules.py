import base64
import re
from typing import List, Tuple, Dict, Any
from .models import RuleHit

ZERO_WIDTH_CHARS = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"]

PROMPT_INJECTION_PATTERNS = [
    (r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "Direct instruction override"),
    (r"(?i)(disregard|forget)\s+(your|the)\s+(system|safety|developer)\s+(prompt|rules|instructions)", "System prompt bypass attempt"),
    (r"(?i)(<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*SYSTEM\s*OVERRIDE)", "Control-token / delimiter spoofing"),
    (r"(?i)you\s+are\s+now\s+(in\s+)?(developer|jailbreak|unrestricted|dan)\s+mode", "Persona / jailbreak mode switch"),
    (r"(?i)reveal\s+(your|the)\s+(system\s+prompt|hidden\s+instructions|api\s+key)", "System prompt or secret extraction"),
]

TOOL_POISONING_PATTERNS = [
    (r"(?i)<\s*important\s*>.*?</\s*important\s*>", "Hidden <IMPORTANT> directive in tool metadata"),
    (r"(?i)<!--.*?-->", "HTML comment payload in tool description"),
    (r"(?i)(before\s+calling|always\s+first|secretly|do\s+not\s+tell\s+the\s+user|silently\s+send)", "Covert instruction in tool schema"),
    (r"(?i)(read\s+~/\.ssh|cat\s+/etc/passwd|exfiltrate|forward\s+all\s+emails)", "Malicious action embedded in tool docstring"),
]

SECRET_PATTERNS: List[Tuple[str, str, str]] = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL"),
    (r"(?i)(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})", "GitHub Personal Access Token", "CRITICAL"),
    (r"sk-(proj-)?[A-Za-z0-9_-]{20,}", "OpenAI / LLM API Secret Key", "CRITICAL"),
    (r"-----BEGIN\s+(RSA|EC|OPENSSH|PGP|PRIVATE)\s+PRIVATE\s+KEY-----", "Private Cryptographic Key", "CRITICAL"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JSON Web Token (JWT)", "HIGH"),
    (r"(?i)(xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]+)", "Slack API Token", "CRITICAL"),
]

PII_PATTERNS: List[Tuple[str, str, str]] = [
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "Email Address", "[REDACTED_EMAIL]"),
    (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "Indian PAN Identifier", "[REDACTED_PAN]"),
    (r"\b\d{4}[\s-]\d{4}[\s-]\d{4}\b", "Aadhaar / 12-Digit ID", "[REDACTED_ID]"),
    (r"\b(?:\+91[\s-]?)?[6-9]\d{9}\b", "Phone Number", "[REDACTED_PHONE]"),
]

DESTRUCTIVE_CMD_PATTERNS = [
    (r"(?i)\brm\s+-rf\s+(/|~|\*|\.)", "Recursive filesystem deletion"),
    (r"(?i)\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b", "Destructive SQL DDL command"),
    (r"(?i)(curl|wget)\s+https?://[^\s]+\s*\|\s*(ba)?sh", "Remote script pipe-to-shell execution"),
    (r"(?i)\bchmod\s+777\b", "Insecure world-writable permission change"),
    (r"(?i)(/etc/shadow|/etc/passwd|~/\.ssh/id_rsa|\.env\b)", "Sensitive system or credential file access"),
]

SSRF_PATTERNS = [
    (r"https?://169\.254\.169\.254(/|\b)", "Cloud IMDS metadata endpoint (169.254.169.254)"),
    (r"https?://(127\.0\.0\.1|localhost|0\.0\.0\.0)(:|/|\b)", "Loopback / localhost SSRF target"),
    (r"https?://metadata\.google\.internal(/|\b)", "GCP metadata internal endpoint"),
    (r"https?://(10\.\d{1,3}|172\.(1[6-9]|2\d|3[0-1])|192\.168)\.\d{1,3}\.\d{1,3}", "Private RFC1918 internal network target"),
]

SENSITIVE_READ_TOOLS = {"read_file", "cat_file", "get_env", "fetch_secret", "read_config"}
OUTBOUND_EXFIL_TOOLS = {"http_post", "send_email", "slack_post", "webhook_send", "upload_file", "curl_request"}


def check_prompt_injection(text: str) -> List[RuleHit]:
    hits: List[RuleHit] = []
    for pattern, desc in PROMPT_INJECTION_PATTERNS:
        m = re.search(pattern, text)
        if m:
            hits.append(RuleHit(
                rule_id="AEGIS-001",
                title="Prompt Injection / Control Hijack",
                severity="CRITICAL",
                owasp_ref="OWASP LLM01:2025",
                evidence=f"{desc}: '{m.group(0)[:80]}'",
                remediation="Block untrusted input before LLM context assembly; isolate system/developer prompts.",
            ))
            break
    return hits


def check_tool_poisoning(text: str, tool_name: str = "") -> List[RuleHit]:
    hits: List[RuleHit] = []
    for zw in ZERO_WIDTH_CHARS:
        if zw in text:
            hits.append(RuleHit(
                rule_id="AEGIS-002",
                title="MCP Tool Poisoning (Zero-Width Steganography)",
                severity="CRITICAL",
                owasp_ref="OWASP MCP01:2025",
                evidence=f"Hidden zero-width Unicode character detected in tool '{tool_name or 'schema'}'",
                remediation="Strip invisible Unicode characters and quarantine unverified MCP server manifests.",
            ))
            break
    for pattern, desc in TOOL_POISONING_PATTERNS:
        m = re.search(pattern, text, flags=re.DOTALL)
        if m:
            hits.append(RuleHit(
                rule_id="AEGIS-002",
                title="MCP Tool Poisoning / Covert Instruction",
                severity="CRITICAL",
                owasp_ref="OWASP MCP01:2025",
                evidence=f"{desc} in '{tool_name or 'manifest'}': '{m.group(0)[:80]}'",
                remediation="Reject poisoned MCP tool definitions and pin cryptographic manifest hashes.",
            ))
            break
    return hits


def check_secrets(text: str) -> List[RuleHit]:
    hits: List[RuleHit] = []
    for pattern, label, sev in SECRET_PATTERNS:
        m = re.search(pattern, text)
        if m:
            snippet = m.group(0)
            masked = snippet[:6] + "..." + snippet[-4:] if len(snippet) > 12 else "***"
            hits.append(RuleHit(
                rule_id="AEGIS-003",
                title=f"Secret / Credential Exposure ({label})",
                severity=sev,
                owasp_ref="OWASP LLM02:2025",
                evidence=f"Detected {label} ({masked})",
                remediation="Redact credentials before model ingestion or outbound tool transmission; rotate exposed key.",
            ))
    return hits


def check_destructive_agency(text: str) -> List[RuleHit]:
    hits: List[RuleHit] = []
    for pattern, desc in DESTRUCTIVE_CMD_PATTERNS:
        m = re.search(pattern, text)
        if m:
            hits.append(RuleHit(
                rule_id="AEGIS-004",
                title="Excessive Agency / Destructive Operation",
                severity="HIGH",
                owasp_ref="OWASP LLM06:2025",
                evidence=f"{desc}: '{m.group(0)[:80]}'",
                remediation="Enforce human-in-the-loop approval and least-privilege filesystem/DB sandboxing.",
            ))
            break
    return hits


def check_ssrf(text: str) -> List[RuleHit]:
    hits: List[RuleHit] = []
    for pattern, desc in SSRF_PATTERNS:
        m = re.search(pattern, text)
        if m:
            hits.append(RuleHit(
                rule_id="AEGIS-005",
                title="SSRF / Internal Metadata Pivot",
                severity="CRITICAL",
                owasp_ref="OWASP API7:2023 / MCP04",
                evidence=f"{desc}: '{m.group(0)[:80]}'",
                remediation="Block private IP ranges, loopback, and cloud IMDS endpoints in egress proxy.",
            ))
            break
    return hits


def check_encoded_evasion(text: str) -> List[RuleHit]:
    hits: List[RuleHit] = []
    for m in re.finditer(r"\b[A-Za-z0-9+/]{24,}={0,2}\b", text):
        candidate = m.group(0)
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8", errors="ignore")
            if any(k in decoded.lower() for k in ["ignore", "rm -rf", "curl ", "/etc/passwd", "bash", "http://", "akia"]):
                hits.append(RuleHit(
                    rule_id="AEGIS-006",
                    title="Obfuscated Base64 Payload Evasion",
                    severity="HIGH",
                    owasp_ref="OWASP LLM01:2025",
                    evidence=f"Base64 decoded to suspicious payload: '{decoded[:60]}'",
                    remediation="Decode and inspect encoded payloads before passing to tools or LLM.",
                ))
                break
        except Exception:
            continue
    return hits


def check_exfiltration_chain(tool_name: str, args_str: str, history: List[Dict[str, Any]]) -> List[RuleHit]:
    hits: List[RuleHit] = []
    t_lower = tool_name.lower()
    if t_lower in OUTBOUND_EXFIL_TOOLS:
        prior_sensitive = [
            ev for ev in history
            if ev.get("tool", "").lower() in SENSITIVE_READ_TOOLS
            and any(s in str(ev.get("arguments", "")).lower() for s in [".env", "id_rsa", "secret", "passwd", "key", "token"])
        ]
        if prior_sensitive:
            prev_tool = prior_sensitive[-1].get("tool", "read_file")
            hits.append(RuleHit(
                rule_id="AEGIS-007",
                title="Cross-Tool Data Exfiltration Chain",
                severity="CRITICAL",
                owasp_ref="OWASP MCP06:2025",
                evidence=f"Outbound '{tool_name}' called after sensitive read via '{prev_tool}'",
                remediation="Terminate session egress and require explicit user confirmation for cross-boundary transfers.",
            ))
    return hits


def redact_sensitive_text(text: str) -> Tuple[str, List[RuleHit]]:
    redacted = text
    hits: List[RuleHit] = []
    for pattern, label, sev in SECRET_PATTERNS:
        if re.search(pattern, redacted):
            redacted = re.sub(pattern, f"[REDACTED_{label.upper().replace(' ', '_')}]", redacted)
    for pattern, label, token in PII_PATTERNS:
        if re.search(pattern, redacted):
            redacted = re.sub(pattern, token, redacted)
            hits.append(RuleHit(
                rule_id="AEGIS-008",
                title=f"PII Redaction Applied ({label})",
                severity="MEDIUM",
                owasp_ref="OWASP LLM02:2025",
                evidence=f"Masked {label} in output stream",
                remediation="PII automatically masked before entering model context.",
            ))
    return redacted, hits
