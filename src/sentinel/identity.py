"""Agent identity: HMAC-signed, expiring bearer tokens.

An agent's identity comes ONLY from a verified token, never from a header or
payload field the agent controls. The secret is supplied via environment
(SENTINEL_TOKEN_SECRET); to match a different token issuer, replace
`verify_token` only.
"""
import base64
import hashlib
import hmac
import json
import time


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sig(secret: str, payload: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def issue_token(agent_id: str, secret: str, ttl: int = 3600) -> str:
    payload = _b64(json.dumps({"agent_id": agent_id, "exp": int(time.time()) + ttl},
                              separators=(",", ":")).encode())
    return f"{payload}.{_sig(secret, payload)}"


def verify_token(token: str | None, secret: str, known_agents) -> tuple[str | None, str]:
    """Return (agent_id, "ok") or (None, reason)."""
    if not token:
        return None, "missing identity token"
    try:
        payload, sig = token.split(".")
        if not hmac.compare_digest(sig, _sig(secret, payload)):
            return None, "invalid token signature"
        claims = json.loads(_unb64(payload))
        agent_id, exp = claims["agent_id"], int(claims["exp"])
    except Exception:
        return None, "malformed identity token"
    if exp < time.time():
        return None, "identity token expired"
    if agent_id not in known_agents:
        return None, f"agent '{agent_id}' is not registered in policy"
    return agent_id, "ok"
