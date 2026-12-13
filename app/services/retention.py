from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import (
    CandidateRecord,
    ConsentRecord,
    DeletionRecord,
    DialogueRecord,
    utcnow,
)
from app.security.audit import record_audit_event
from app.security.vault import VaultService


def is_minor_birth_ym(birth_ym: str, now: datetime | None = None) -> bool:
    """Check if YYYY-MM indicates age < 18 at reference time."""
    ref = now or utcnow()
    parts = birth_ym.strip().split("-")
    if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
        return False
    year, month = int(parts[0]), int(parts[1])
    age_months = (ref.year - year) * 12 + (ref.month - month)
    return age_months < 18 * 12


def compute_retention_until(
    *,
    is_minor: bool,
    status: str = "new",
    now: datetime | None = None,
) -> datetime:
    settings = get_settings()
    ref = now or utcnow()
    if is_minor:
        return ref + timedelta(hours=settings.retention_minor_hours)
    if status == "hired":
        return ref + timedelta(days=365 * 3)
    return ref + timedelta(days=settings.retention_unhired_days)


def purge_candidate_pii(
    db: Session,
    vault: VaultService,
    *,
    candidate: CandidateRecord,
    trigger: str,
    actor_id: str,
    actor_role: str,
    now: datetime | None = None,
) -> DeletionRecord:
    """Delete vault ciphertexts + raw dialogues, anonymize candidate row, write deletion + audit logs."""
    ts = now or utcnow()
    affected: list[str] = []

    vault_purged = vault.purge_by_candidate(db, candidate.id, now=ts)
    if vault_purged > 0:
        affected.append(f"vault_records:{vault_purged}")

    dialogues = (
        db.query(DialogueRecord)
        .filter(DialogueRecord.candidate_id == candidate.id, DialogueRecord.is_deleted.is_(False))
        .all()
    )
    for dlg in dialogues:
        dlg.redacted_content = "[DELETED]"
        dlg.is_deleted = True
    if dialogues:
        affected.append(f"dialogue_records:{len(dialogues)}")

    if not candidate.anonymized:
        candidate.name_token = "ANONYMIZED"
        candidate.phone_token = "ANONYMIZED"
        candidate.area_text = "ANONYMIZED"
        candidate.start_text = ""
        candidate.experience_text = ""
        candidate.anonymized = True
        candidate.updated_at = ts
        affected.append("candidates:1")

    deletion_rec = DeletionRecord(
        id=f"del_{uuid.uuid4().hex[:16]}",
        candidate_id=candidate.id,
        trigger=trigger,
        action_taken="anonymized",
        affected_tables=",".join(affected) if affected else "none",
        deleted_by=actor_id,
        deleted_at=ts,
    )
    db.add(deletion_rec)
    db.flush()

    record_audit_event(
        db,
        actor_id=actor_id,
        actor_role=actor_role,
        action=f"retention.{trigger}",
        resource_type="candidate",
        resource_id=candidate.id,
        city_id=candidate.city_id,
        station_id=candidate.station_id,
        reason=trigger,
        outcome="allowed",
        details={"deletion_id": deletion_rec.id, "affected": affected},
        now=ts,
    )
    db.refresh(deletion_rec)
    return deletion_rec


def run_retention_cleanup(
    db: Session,
    vault: VaultService,
    *,
    as_of: datetime | None = None,
    actor_id: str = "system_retention_job",
    actor_role: str = "admin",
) -> dict[str, Any]:
    """
    Execute scheduled retention cleanup at `as_of`:
      1. Expired candidates (unhired > 90d or minor > 24h) -> purge vault + anonymize + DeletionRecord
      2. Expired raw dialogues (> 30d) -> delete dialogue content + DeletionRecord
    """
    ref = as_of or utcnow()
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=timezone.utc)

    deleted_candidates: list[str] = []
    deleted_dialogues: list[str] = []
    deletion_ids: list[str] = []

    candidates = db.query(CandidateRecord).filter(CandidateRecord.anonymized.is_(False)).all()
    for cand in candidates:
        ret = cand.retention_until
        if ret.tzinfo is None:
            ret = ret.replace(tzinfo=timezone.utc)
        if ret <= ref:
            trig = "minor_24h" if cand.is_minor else "retention_expired"
            drec = purge_candidate_pii(
                db,
                vault,
                candidate=cand,
                trigger=trig,
                actor_id=actor_id,
                actor_role=actor_role,
                now=ref,
            )
            deleted_candidates.append(cand.id)
            deletion_ids.append(drec.id)

    dialogues = db.query(DialogueRecord).filter(DialogueRecord.is_deleted.is_(False)).all()
    for dlg in dialogues:
        ret = dlg.retention_until
        if ret.tzinfo is None:
            ret = ret.replace(tzinfo=timezone.utc)
        if ret <= ref:
            dlg.redacted_content = "[DELETED]"
            dlg.is_deleted = True
            drec = DeletionRecord(
                id=f"del_{uuid.uuid4().hex[:16]}",
                candidate_id=dlg.candidate_id,
                trigger="dialogue_retention_expired",
                action_taken="deleted",
                affected_tables=f"dialogue_records:{dlg.id}",
                deleted_by=actor_id,
                deleted_at=ref,
            )
            db.add(drec)
            db.flush()
            record_audit_event(
                db,
                actor_id=actor_id,
                actor_role=actor_role,
                action="retention.dialogue_expired",
                resource_type="dialogue",
                resource_id=dlg.id,
                reason="dialogue_retention_expired",
                outcome="allowed",
                details={"deletion_id": drec.id, "candidate_id": dlg.candidate_id},
                now=ref,
            )
            deleted_dialogues.append(dlg.id)
            deletion_ids.append(drec.id)

    return {
        "as_of": ref.isoformat(),
        "candidates_purged": len(deleted_candidates),
        "dialogues_purged": len(deleted_dialogues),
        "candidate_ids": deleted_candidates,
        "dialogue_ids": deleted_dialogues,
        "deletion_record_ids": deletion_ids,
    }


def withdraw_candidate_consent(
    db: Session,
    vault: VaultService,
    *,
    candidate_id: str,
    actor_id: str,
    actor_role: str = "candidate",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Immediately mark consent withdrawn and purge all candidate PII."""
    ts = now or utcnow()
    consents = (
        db.query(ConsentRecord)
        .filter(ConsentRecord.candidate_id == candidate_id, ConsentRecord.status == "granted")
        .all()
    )
    for c in consents:
        c.status = "withdrawn"
        c.withdrawn_at = ts

    cand = db.get(CandidateRecord, candidate_id)
    deletion_id = None
    if cand is not None:
        drec = purge_candidate_pii(
            db,
            vault,
            candidate=cand,
            trigger="consent_withdrawn",
            actor_id=actor_id,
            actor_role=actor_role,
            now=ts,
        )
        deletion_id = drec.id
    else:
        purged = vault.purge_by_candidate(db, candidate_id, now=ts)
        drec = DeletionRecord(
            id=f"del_{uuid.uuid4().hex[:16]}",
            candidate_id=candidate_id,
            trigger="consent_withdrawn",
            action_taken="deleted",
            affected_tables=f"vault_records:{purged}",
            deleted_by=actor_id,
            deleted_at=ts,
        )
        db.add(drec)
        db.flush()
        record_audit_event(
            db,
            actor_id=actor_id,
            actor_role=actor_role,
            action="retention.consent_withdrawn",
            resource_type="candidate",
            resource_id=candidate_id,
            reason="consent_withdrawn",
            outcome="allowed",
            details={"deletion_id": drec.id, "vault_purged": purged},
            now=ts,
        )
        deletion_id = drec.id

    return {
        "candidate_id": candidate_id,
        "consent_status": "withdrawn",
        "deletion_record_id": deletion_id,
        "withdrawn_at": ts.isoformat(),
    }
