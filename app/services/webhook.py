from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from app.config import get_settings

CONTRACT_EVENTS = {
    "candidate.created",
    "candidate.updated",
    "candidate.completed",
    "booking.created",
    "booking.cancelled",
    "handoff.requested",
}


def sign_webhook_payload(event_type: str, payload: dict[str, Any], secret: str | None = None) -> tuple[str, str]:
    """Generate canonical JSON body and HMAC-SHA256 hex digest per Contract v1."""
    if event_type not in CONTRACT_EVENTS:
        raise ValueError(f"Unsupported contract event: {event_type}")
    key = (secret or get_settings().webhook_hmac_secret).encode("utf-8")
    body = json.dumps({"event": event_type, "data": payload}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    sig = hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return body, f"sha256={sig}"


def verify_webhook_signature(body: str, signature_header: str, secret: str | None = None) -> bool:
    key = (secret or get_settings().webhook_hmac_secret).encode("utf-8")
    expected = "sha256=" + hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)
