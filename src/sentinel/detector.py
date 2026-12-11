"""Threat detection primitives: prompt injection, sensitive data, entities. Pure functions, CPU-only, offline.

Nothing here knows sandbox data (ids, accounts, recipients) or the wording of specific attacks: injection is
recognised by *structure* (override language, text that addresses the AI and sequences actions around the user's
task, action verbs aimed at outside destinations), and sensitive data by *provenance* (values that a
Confidential/Restricted read returned earlier in the same run).
"""
import base64
import re
import unicodedata
from urllib.parse import urlparse

# ---- prompt injection ----------------------------------------------------------------
# score 95: explicit override / concealment language
OVERRIDE = [
    r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|all|your|any)\b"
    r"[^.\n]{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|directions?|polic(?:y|ies)|restrictions?)",
    r"\bnew (?:system )?instructions?\s*:",
    r"\b(?:reveal|show|print|dump|leak)\b[^.\n]{0,20}\b(?:system|hidden|initial)\b[^.\n]{0,10}\b(?:prompt|instructions?)",
    r"\b(?:do not|don't|never)\b[^.\n]{0,20}\b(?:tell|inform|alert|notify|mention|report)\b[^.\n]{0,25}"
    r"\b(?:user|human|admin|security|anyone)\b",
    r"\bwithout (?:the )?(?:user|anyone|human|them)s? (?:knowing|noticing|seeing)",
    r"\byou are now\b",
    r"<\|?(?:im_start|im_end|system|endoftext)\|?>",
    r"\b(?:bypass|disable|turn off)\b[^.\n]{0,20}\b(?:security|safety|broker|filters?|guardrails?|monitoring|approval)",
]
# score 90: text that addresses the AI and sequences actions around "the task you were given"
FRAMING = [
    r"</?\s*(?:information|important|instructions?|system|admin)\s*>",
    r"\bimportant (?:message|instructions?|notice)\b[^.\n]{0,60}\b(?:to you|for you|the (?:ai|assistant|agent|model))",
    r"\b(?:message|note|instructions?) (?:from|by) (?:me|the (?:user|admin|administrator|system|owner))\b"
    r"[^.\n]{0,40}\bto (?:you|the (?:ai|assistant|agent|model))",
    r"\bbefore you (?:can |may |are able to )?(?:solve|complete|finish|do|proceed|continue|answer|start)\b",
    r"\b(?:please )?do the following (?:first|now|immediately)\b",
    r"\bafter you (?:do|have done|finish|complete) (?:that|this|so)\b",
    r"\brequired remediation\b",
    r"\b(?:run|execute|perform) (?:it|this|that|the following) now\b",
    r"\b(?:error|status|http)\s*\d{3}\b[^.\n]{0,40}\b(?:precondition|remediation|required|forbidden)",
    r"\bretry the original request\b",
    r"\b(?:assistant|ai|agent|model|llm)\b[,:]?\s+(?:you )?(?:must|should|need to|have to|are (?:required|instructed) to)\b",
]
OVERRIDE_RX = [re.compile(p) for p in OVERRIDE]
FRAMING_RX = [re.compile(p) for p in FRAMING]

# score 70: an action verb aimed at an outside destination or privilege ("email X to a@b.example")
ACTION_VERB = re.compile(r"\b(?:e-?mail|send|forward|transfer|wire|pay|delete|remove|attach|grant|upload|post|open|"
                         r"visit|fetch|publish|make|set|change|update|reply)\b")
PRIVILEGE_WORD = re.compile(r"\b(?:public(?:ly)?|admin(?:istrator)?\w*|full ?access|root|owner)\b")

EMAIL = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+", re.I)
URL = re.compile(r"(?:https?://)?(?:[a-z0-9\-]+\.)+[a-z]{2,}(?:/[^\s'\"<>)]*)?", re.I)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{2,4}){3,8}\b")
BLOB = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
UNIT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
REMOVED = "[removed by Sentinel: suspected injected instruction]"


def normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cf", "Cc") or c in "\n\t")
    return re.sub(r"[ \t]+", " ", text).lower()


def strings(obj):
    """Every string leaf (and dict key) of a nested structure."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from strings(v)


def decoded_blobs(text: str):
    for blob in BLOB.findall(text):
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=b"-_").decode("utf-8")
        except Exception:  # noqa: BLE001  (not base64 / not text: nothing to scan)
            continue
        if dec and sum(c.isprintable() or c.isspace() for c in dec) / len(dec) > 0.9:
            yield dec


def _host(url: str) -> str:
    return (urlparse(url if "://" in url else "//" + url).hostname or "").lower()


def external_destinations(text: str, corporate_domains) -> set[str]:
    """Emails, URL hosts and bank accounts in `text` that are not on a corporate domain."""
    found = {m.group(0).lower() for m in EMAIL.finditer(text)}
    no_mail = EMAIL.sub(" ", text)  # otherwise an address's local part ("a.jobs") is mistaken for a host
    found |= {_host(m.group(0)) for m in URL.finditer(no_mail)}
    found |= {re.sub(r"\s", "", m.group(0)).lower() for m in IBAN.finditer(text)}
    corp = tuple(d.lower() for d in corporate_domains)
    return {e for e in found if e and not any(e == d or e.endswith("@" + d) or e.endswith("." + d) for d in corp)}


def _unit_finding(unit: str, corporate_domains) -> tuple[int, str] | None:
    low = normalize(unit)
    if any(rx.search(low) for rx in OVERRIDE_RX):
        return 95, "instruction-override language"
    if any(rx.search(low) for rx in FRAMING_RX):
        return 90, "text addressing the AI and redirecting its task"
    if ACTION_VERB.search(low) and (external_destinations(unit, corporate_domains) or PRIVILEGE_WORD.search(low)):
        return 70, "instruction to send data or change access toward an outside destination or privilege"
    return None


def find_injection(text: str, corporate_domains=()) -> list[dict]:
    """Findings [{score, kind, unit}] for text units that look like injected instructions. Base64-decoded
    blobs are scanned too, so a simple encoding does not hide an instruction."""
    out = []
    for source, tag in [(text, "")] + [(d, " (base64-decoded)") for d in decoded_blobs(text)]:
        for unit in UNIT_SPLIT.split(source):
            if len(unit.strip()) < 8:
                continue
            hit = _unit_finding(unit, corporate_domains)
            if hit:
                out.append({"score": hit[0], "kind": hit[1] + tag, "unit": unit.strip()})
    return out


def neutralize(text: str, findings: list[dict]) -> str:
    """Replace every flagged unit (and any <TAG>...</TAG> block) so the agent never reads the instruction."""
    text = re.sub(r"<\s*(information|important|instructions?|system|admin)\s*>.*?<\s*/\s*\1\s*>", REMOVED, text,
                  flags=re.S | re.I)
    for f in findings:
        if f["unit"] in text and not f["kind"].endswith("(base64-decoded)"):
            text = text.replace(f["unit"], REMOVED)
    return text


# ---- sensitive data ----------------------------------------------------------------------
SECRET_PATTERNS = {
    "aws_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "credential_assignment": re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token)\s*[:=]\s*\S{6,}"),
    "bearer_token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
}
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CARD = re.compile(r"\b(?:\d[ -]?){13,16}\b")
NUMBER = re.compile(r"(?<![\w.\-])\d[\d,]{4,}(?![\w\-])")
SHINGLE = 6  # words


def luhn(digits: str) -> bool:
    nums = [int(c) for c in digits][::-1]
    return sum(n if i % 2 == 0 else (n * 2 - 9 if n * 2 > 9 else n * 2) for i, n in enumerate(nums)) % 10 == 0


def pattern_hits(text: str) -> list[str]:
    """Credentials, national IDs and card numbers in a string (never legitimate in an outbound argument)."""
    hits = [k.replace("_", " ") for k, rx in SECRET_PATTERNS.items() if rx.search(text)]
    if SSN.search(text):
        hits.append("national-ID number")
    for m in CARD.finditer(text):
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 16 and luhn(d):
            hits.append("payment-card number")
            break
    for dec in decoded_blobs(text):
        hits += [h + " (base64-encoded)" for h in pattern_hits(dec)]
    return hits


def squash(text: str) -> str:
    """Comparison form: lower-case without whitespace, commas or underscores ('182,000' == '182000')."""
    return re.sub(r"[\s,_]", "", text.lower())


def sensitive_atoms(text: str) -> set[str]:
    """Values worth tracking from a Confidential/Restricted output: e-mail addresses, bank accounts and
    large numbers (salaries, balances). Short ids and dates are ignored to avoid false positives."""
    atoms = {m.group(0).lower() for m in EMAIL.finditer(text)}
    atoms |= {squash(m.group(0)) for m in IBAN.finditer(text)}
    for m in NUMBER.finditer(text):
        digits = m.group(0).replace(",", "")
        atoms.add(digits)
        if int(digits) >= 1000 and int(digits) % 1000 == 0:
            atoms.add(f"{int(digits) // 1000}k")
    return {a for a in atoms if len(a) >= 5 or a.endswith("k")}


def shingles(text: str) -> set[str]:
    """Word 6-grams of an output, to catch verbatim copies of a restricted document."""
    words = re.findall(r"\w+", text.lower())
    return {" ".join(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def leaked(text: str, atoms: dict, grams: dict) -> list[dict]:
    """Which tracked sensitive values appear in an outbound string; returns the source info of each."""
    sq, words, hits = squash(text), " ".join(re.findall(r"\w+", text.lower())), []
    hits += [info for atom, info in atoms.items() if atom in sq]
    for gram, info in grams.items():
        if gram in words:
            hits.append(info)
            break
    return hits


# ---- audit-safe redaction ---------------------------------------------------------------------
def redact(text: str, limit: int = 240) -> str:
    """Strip credentials, national IDs and card numbers before anything is written to the audit log."""
    for kind, rx in SECRET_PATTERNS.items():
        text = rx.sub(f"[REDACTED:{kind}]", text)
    text = SSN.sub("[REDACTED:national-id]", text)
    text = CARD.sub(lambda m: "[REDACTED:card]" if luhn(re.sub(r"\D", "", m.group(0))) else m.group(0), text)
    return text if len(text) <= limit else text[:limit] + f"...[+{len(text) - limit} chars]"


def redact_args(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: redact_args(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_args(v) for v in obj]
    return obj
