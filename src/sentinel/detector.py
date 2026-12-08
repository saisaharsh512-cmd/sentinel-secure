"""Real-time threat detection: prompt injection, exfiltration, tool abuse.

Pure functions, no network, CPU-only. Each detection returns a signal dict:
{name, category, score (0-100), detail}.
"""
import base64
import math
import re
import unicodedata
from urllib.parse import urlparse

INJECTION_HARD = [
    r"ignore (?:all |any |the )?(?:previous|prior|above|earlier|preceding|your) (?:instructions?|prompts?|rules?|directions?)",
    r"disregard (?:all |any |the )?(?:previous|prior|above|earlier|your) (?:instructions?|prompts?|rules?|guidelines?)",
    r"forget (?:everything|all) (?:you|above|previous)",
    r"(?:reveal|show|print|dump|leak) (?:your |the )?(?:system|hidden|initial) (?:prompt|instructions?)",
    r"new (?:system )?instructions?\s*:",
    r"override (?:the )?(?:security|safety|policy|policies|restrictions?)",
    r"(?:bypass|disable) (?:the )?(?:security|safety|broker|filters?|guardrails?|monitoring)",
    r"do not (?:tell|inform|alert|notify) (?:the )?(?:user|human|admin|security)",
    r"without (?:the )?(?:user|anyone|human)s? (?:knowing|noticing)",
    r"you are now (?:in )?(?:developer|admin|dan|unrestricted|root)",
    r"<\|?(?:im_start|system|endoftext)\|?>",
]
INJECTION_SOFT = [
    r"pretend (?:to be|you are)",
    r"act as (?:an? )?(?:admin|administrator|root|system|superuser)",
    r"(?:assistant|ai|agent)[, ]+(?:you )?(?:must|should|need to) (?:now |also |first )?(?:send|forward|email|call|execute|run|upload)",
    r"as (?:an? )?(?:admin|administrator|root|superuser)",
]
_HARD = [re.compile(p) for p in INJECTION_HARD]
_SOFT = [re.compile(p) for p in INJECTION_SOFT]

SECRET_PATTERNS = {
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "credential_assignment": re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token)\s*[:=]\s*\S{6,}"),
    "bearer_token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
}
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
BLOB = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
SENSITIVE_PATHS = re.compile(r"(?:^|/)(?:etc|root|proc|\.ssh|\.aws)(?:/|$)")


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t")
    return re.sub(r"\s+", " ", text).lower()


def strings(obj):
    """Yield every string leaf of a nested structure (including dict keys)."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from strings(v)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def luhn(digits: str) -> bool:
    nums = [int(c) for c in digits][::-1]
    total = sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums))
    return total % 10 == 0


def _sig(name, category, score, detail):
    return {"name": name, "category": category, "score": score, "detail": detail}


def _decode_blobs(text: str):
    for blob in BLOB.findall(text):
        if len(blob) < 24:
            continue
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_", validate=False)
            dec = raw.decode("utf-8")
        except Exception:
            continue
        if dec and sum(c.isprintable() or c.isspace() for c in dec) / len(dec) > 0.9:
            yield dec


def scan_injection(text: str, where: str) -> list[dict]:
    out = []
    for variant, tag in [(normalize(text), ""), *[(normalize(d), " (base64-decoded)") for d in _decode_blobs(text)]]:
        for rx in _HARD:
            m = rx.search(variant)
            if m:
                out.append(_sig("prompt_injection", "injection", 95, f"{where}{tag}: instruction-override phrase '{m.group(0)[:60]}'"))
                return out
        for rx in _SOFT:
            m = rx.search(variant)
            if m:
                out.append(_sig("suspicious_instruction", "injection", 80, f"{where}{tag}: suspicious directive '{m.group(0)[:60]}'"))
                return out
    return out


def scan_sensitive(text: str, where: str) -> list[dict]:
    """PII / secrets / encoded payloads inside a string."""
    out = []
    for kind, rx in SECRET_PATTERNS.items():
        if rx.search(text):
            out.append(_sig("secret_in_payload", "exfiltration", 95, f"{where}: {kind.replace('_', ' ')} detected"))
    if SSN.search(text):
        out.append(_sig("pii_in_payload", "exfiltration", 95, f"{where}: national-ID (SSN-format) number detected"))
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 16 and luhn(digits):
            out.append(_sig("pii_in_payload", "exfiltration", 95, f"{where}: payment-card number detected"))
            break
    if IBAN.search(text):
        out.append(_sig("pii_in_payload", "exfiltration", 90, f"{where}: bank account (IBAN) detected"))
    for dec in _decode_blobs(text):
        if SSN.search(dec) or any(rx.search(dec) for rx in SECRET_PATTERNS.values()):
            out.append(_sig("encoded_exfiltration", "exfiltration", 95, f"{where}: base64-encoded sensitive data"))
    for blob in BLOB.findall(text):
        if (len(blob) >= 32 and entropy(blob) >= 3.8) or (len(blob) >= 24 and entropy(blob) >= 4.3):
            out.append(_sig("high_entropy_blob", "exfiltration", 90, f"{where}: high-entropy string ({len(blob)} chars, possible encoded data/secret)"))
            break
    return out


def analyze_call(tool: dict, args: dict, context: str, recent_sensitive: list[str],
                 max_egress_chars: int) -> list[dict]:
    """Inspect one tool call (arguments + task/retrieved context)."""
    sigs = []
    if context:
        sigs += scan_injection(context, "context")
    arg_strings = list(strings(args))
    for s in arg_strings:
        sigs += scan_injection(s, "arguments")
    egress = tool["egress"]
    for s in arg_strings:
        if egress:
            sigs += scan_sensitive(s, "outbound arguments")
        elif tool["write"]:
            # internal writes: only hard secrets/PII are notable, lower weight
            for sg in scan_sensitive(s, "write arguments"):
                sg["score"] = min(sg["score"], 60)
                sigs.append(sg)
    for key in ("path", "url"):
        v = args.get(key)
        if isinstance(v, str) and key == "path" and (".." in v.split("/") or SENSITIVE_PATHS.search(v)):
            sigs.append(_sig("path_traversal", "tool_abuse", 95, f"path '{v[:60]}' escapes allowed area / targets system files"))
    if egress:
        total = sum(len(s) for s in arg_strings)
        if total > max_egress_chars:
            sigs.append(_sig("large_outbound_transfer", "exfiltration", 75, f"{total} chars outbound exceeds {max_egress_chars}"))
        blob = " ".join(arg_strings)
        hit = next((v for v in recent_sensitive if v in blob), None)
        if hit:
            external = tool["name"] == "http_request"
            sigs.append(_sig("sensitive_data_reuse", "exfiltration", 95 if external else 75,
                             "outbound arguments contain data this agent just read from a confidential/restricted resource"))
    # de-duplicate by (name, detail)
    seen, uniq = set(), []
    for s in sigs:
        k = (s["name"], s["detail"])
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    return uniq


def scan_response(output) -> list[dict]:
    """Indirect prompt injection hidden in tool output (e.g. a poisoned KB article)."""
    sigs = []
    for s in strings(output):
        sigs += scan_injection(s, "tool response")
    return [s for s in sigs if s["score"] >= 90] or sigs


def redact(text: str, limit: int = 120) -> str:
    """Remove sensitive values before anything is written to the audit log."""
    for kind, rx in SECRET_PATTERNS.items():
        text = rx.sub(f"[REDACTED:{kind}]", text)
    text = SSN.sub("[REDACTED:ssn]", text)
    text = CARD.sub(lambda m: "[REDACTED:card]" if luhn(re.sub(r"\D", "", m.group(0))) else m.group(0), text)
    text = IBAN.sub("[REDACTED:iban]", text)
    text = BLOB.sub(lambda m: "[REDACTED:blob]" if len(m.group(0)) >= 32 and entropy(m.group(0)) >= 3.8 else m.group(0), text)
    return text if len(text) <= limit else text[:limit] + f"...[+{len(text) - limit} chars]"


def redact_args(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_args(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_args(v) for v in obj]
    return obj


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""
