from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import AuditAlert, AuditLog

GENESIS_HASH = "0" * 64


def _canonical_record_payload(row: AuditLog) -> str:
    payload = {
        "seq": row.seq,
        "event_id": row.event_id,
        "ts": row.ts,
        "actor_id": row.actor_id,
        "actor_role": row.actor_role,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "city_id": row.city_id,
        "station_id": row.station_id,
        "reason": row.reason,
        "outcome": row.outcome,
        "details_json": row.details_json,
        "prev_hash": row.prev_hash,
        "retain_until": row.retain_until,
    }
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_record_hash(row: AuditLog) -> str:
    canonical = _canonical_record_payload(row)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SlidingWindowCounter:
    """In-memory sliding window with optional Redis backend for anomaly detection."""

    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._redis = None
        settings = get_settings()
        if settings.redis_url:
            try:
                import redis

                client = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=1)
                client.ping()
                self._redis = client
            except Exception:
                self._redis = None

    def record_and_count(self, key: str, window_sec: int, now_ts: float | None = None) -> int:
        ts = now_ts if now_ts is not None else time.time()
        if self._redis is not None:
            try:
                rkey = f"audit_anomaly:{key}"
                pipe = self._redis.pipeline()
                pipe.zadd(rkey, {f"{ts}:{uuid.uuid4().hex[:8]}": ts})
                pipe.zremrangebyscore(rkey, "-inf", ts - window_sec)
                pipe.zcard(rkey)
                pipe.expire(rkey, window_sec + 5)
                res = pipe.execute()
                return int(res[2])
            except Exception:
                pass
        dq = self._buckets[key]
        dq.append(ts)
        cutoff = ts - window_sec
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)

    def reset(self) -> None:
        self._buckets.clear()


_anomaly_counter = SlidingWindowCounter()


def reset_anomaly_counter() -> None:
    _anomaly_counter.reset()


def record_audit_event(
    db: Session,
    *,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str = "allowed",
    reason: str = "",
    city_id: str | None = None,
    station_id: str | None = None,
    details: dict[str, Any] | None = None,
    now: datetime | None = None,
) -> tuple[AuditLog, AuditAlert | None]:
    """Append an immutable hash-chained audit record and evaluate anomaly thresholds."""
    settings = get_settings()
    ts_dt = now or datetime.now(timezone.utc)
    ts_iso = ts_dt.astimezone(timezone.utc).isoformat()
    retain_until = (ts_dt + timedelta(days=max(settings.retention_audit_days, 185))).astimezone(timezone.utc).isoformat()

    last = db.query(AuditLog).order_by(AuditLog.seq.desc()).first()
    next_seq = (last.seq + 1) if last is not None else 1
    prev_hash = last.record_hash if last is not None else GENESIS_HASH

    row = AuditLog(
        seq=next_seq,
        event_id=f"aud_{uuid.uuid4().hex}",
        ts=ts_iso,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        city_id=city_id,
        station_id=station_id,
        reason=reason,
        outcome=outcome,
        details_json=json.dumps(details or {}, sort_keys=True, ensure_ascii=False),
        prev_hash=prev_hash,
        record_hash="",
        retain_until=retain_until,
    )
    row.record_hash = compute_record_hash(row)
    db.add(row)

    alert: AuditAlert | None = None
    win = settings.anomaly_view_window_sec
    if action in {"vault.detokenize", "candidate.view_full"}:
        cnt = _anomaly_counter.record_and_count(f"view:{actor_id}", win, ts_dt.timestamp())
        if cnt >= settings.anomaly_view_threshold:
            alert = AuditAlert(
                id=f"alt_{uuid.uuid4().hex[:16]}",
                actor_id=actor_id,
                alert_type="BULK_VIEW_ANOMALY",
                event_count=cnt,
                window_seconds=win,
                details_json=json.dumps({"action": action, "trigger_event_id": row.event_id}),
                created_at=ts_dt,
            )
            db.add(alert)
    elif action in {"data.export", "rights.export"}:
        cnt = _anomaly_counter.record_and_count(f"export:{actor_id}", win, ts_dt.timestamp())
        if cnt >= settings.anomaly_export_threshold:
            alert = AuditAlert(
                id=f"alt_{uuid.uuid4().hex[:16]}",
                actor_id=actor_id,
                alert_type="BULK_EXPORT_ANOMALY",
                event_count=cnt,
                window_seconds=win,
                details_json=json.dumps({"action": action, "trigger_event_id": row.event_id}),
                created_at=ts_dt,
            )
            db.add(alert)

    db.commit()
    db.refresh(row)
    if alert is not None:
        db.refresh(alert)
    return row, alert


@dataclass
class ChainTamperFinding:
    seq: int
    event_id: str
    issue: str
    expected_hash: str
    actual_hash: str


def verify_audit_chain(db: Session) -> dict[str, Any]:
    """
    Walk the entire audit_logs table in seq order and verify:
      1. Sequential continuity (no silently deleted middle rows)
      2. prev_hash links accurately to previous row's record_hash
      3. record_hash matches recomputed SHA-256 over canonical fields
    Returns exact tampered row positions if any tampering occurred.
    """
    rows = db.query(AuditLog).order_by(AuditLog.seq.asc()).all()
    findings: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        if row.seq != expected_seq:
            findings.append(
                {
                    "seq": row.seq,
                    "event_id": row.event_id,
                    "issue": f"missing_sequence_gap: expected seq {expected_seq}, found {row.seq}",
                    "expected_hash": expected_prev,
                    "actual_hash": row.prev_hash,
                }
            )
        if row.prev_hash != expected_prev:
            findings.append(
                {
                    "seq": row.seq,
                    "event_id": row.event_id,
                    "issue": "prev_hash_mismatch",
                    "expected_hash": expected_prev,
                    "actual_hash": row.prev_hash,
                }
            )
        recomputed = compute_record_hash(row)
        if row.record_hash != recomputed:
            findings.append(
                {
                    "seq": row.seq,
                    "event_id": row.event_id,
                    "issue": "record_hash_tampered",
                    "expected_hash": recomputed,
                    "actual_hash": row.record_hash,
                }
            )
        expected_prev = row.record_hash
        expected_seq = row.seq + 1

    return {
        "valid": len(findings) == 0,
        "checked_rows": len(rows),
        "tampered_count": len(findings),
        "findings": findings,
    }
