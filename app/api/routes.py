from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import (
    AccessApproval,
    AuditAlert,
    AuditLog,
    CandidateRecord,
    ConsentRecord,
    DeletionRecord,
    DialogueRecord,
    VaultRecord,
    RightsRequest,
    utcnow,
)
from app.db.session import get_db
from app.schemas import (
    ApprovalCreateRequest,
    ApprovalDecisionRequest,
    CandidateCreateRequest,
    CandidateOut,
    ConsentCreateRequest,
    DetokenizeRequest,
    DetokenizeResponse,
    DialogueCreateRequest,
    ExportCandidateRequest,
    KeyRotateRequest,
    RedactEntityOut,
    RedactRequest,
    RedactResponse,
    RestoreRequest,
    RetentionRunRequest,
    RightsRequestCreate,
    RightsRequestProcess,
    SafeLLMChatRequest,
    TokenizeRequest,
    TokenizeResponse,
    WithdrawConsentRequest,
)
from app.security.audit import record_audit_event, verify_audit_chain
from app.security.kms import get_kms_provider
from app.security.rbac import (
    CandidatePrincipal,
    Role,
    StaffPrincipal,
    enforce_scope_or_403,
    get_current_candidate,
    get_current_staff,
    require_roles,
    verify_approval_if_required,
)
from app.security.vault import VaultService
from app.services.retention import (
    compute_retention_until,
    is_minor_birth_ym,
    purge_candidate_pii,
    run_retention_cleanup,
    withdraw_candidate_consent,
)
from rider_pii_redactor import PIIRedactor

router = APIRouter(prefix="/api/v1")
_redactor = PIIRedactor()


def _vault() -> VaultService:
    return VaultService(get_kms_provider())


def _error(code: str, message: str, http_status: int) -> HTTPException:
    return HTTPException(status_code=http_status, detail={"code": code, "message": message})


# ---------------------------------------------------------------------------
# 1. PII Vault: tokenize / detokenize / KMS key rotation
# ---------------------------------------------------------------------------


@router.post("/vault/tokenize", response_model=TokenizeResponse, tags=["vault"])
def tokenize_pii(
    req: TokenizeRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
    db: Session = Depends(get_db),
) -> TokenizeResponse:
    if req.city_id or req.station_id:
        enforce_scope_or_403(
            db,
            principal,
            city_id=req.city_id,
            station_id=req.station_id,
            action="vault.tokenize",
            resource_type="vault",
            resource_id=req.candidate_id or req.type,
        )
    try:
        rec = _vault().tokenize(
            db,
            field_type=req.type,
            value=req.value,
            candidate_id=req.candidate_id,
            city_id=req.city_id,
            station_id=req.station_id,
        )
    except ValueError as exc:
        raise _error("INVALID_PII_INPUT", str(exc), status.HTTP_422_UNPROCESSABLE_CONTENT) from exc

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="vault.tokenize",
        resource_type="vault_record",
        resource_id=rec.token,
        city_id=req.city_id,
        station_id=req.station_id,
        outcome="allowed",
        details={"field_type": rec.field_type, "key_version": rec.key_version},
    )
    return TokenizeResponse(
        token=rec.token,
        type=rec.field_type,
        masked=rec.masked_value,
        key_version=rec.key_version,
    )


@router.post("/vault/detokenize", response_model=DetokenizeResponse, tags=["vault"])
def detokenize_pii(
    req: DetokenizeRequest,
    principal: StaffPrincipal = Depends(get_current_staff),
    db: Session = Depends(get_db),
) -> DetokenizeResponse:
    # Step 1: Reason is strictly mandatory for ALL roles (including admin); record audit on denial
    clean_reason = (req.reason or "").strip()
    if not clean_reason:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action="vault.detokenize",
            resource_type="vault_record",
            resource_id=req.token,
            reason="",
            outcome="denied",
            details={"deny_code": "REASON_REQUIRED"},
        )
        raise _error(
            "REASON_REQUIRED",
            "Detokenize requires a non-empty business reason",
            status.HTTP_422_UNPROCESSABLE_CONTENT,
        )

    # Step 2: Role gate — auditor is strictly read-only on audit logs and cannot detokenize raw PII
    if principal.role not in {Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER}:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action="vault.detokenize",
            resource_type="vault_record",
            resource_id=req.token,
            reason=clean_reason,
            outcome="denied",
            details={"deny_code": "FORBIDDEN_ROLE"},
        )
        raise _error(
            "FORBIDDEN_ROLE",
            f"Role '{principal.role.value}' is not authorized to detokenize PII",
            status.HTTP_403_FORBIDDEN,
        )

    rec = db.get(VaultRecord, req.token)
    if rec is None or rec.is_deleted:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action="vault.detokenize",
            resource_type="vault_record",
            resource_id=req.token,
            reason=clean_reason,
            outcome="denied",
            details={"deny_code": "TOKEN_NOT_FOUND"},
        )
        raise _error("TOKEN_NOT_FOUND", "Vault token not found or already purged", status.HTTP_404_NOT_FOUND)

    # Step 3: City / station data scope check
    enforce_scope_or_403(
        db,
        principal,
        city_id=rec.city_id,
        station_id=rec.station_id,
        action="vault.detokenize",
        resource_type="vault_record",
        resource_id=rec.token,
    )

    # Step 4: Approval gate for viewing full PII (required for non-admin roles)
    if not verify_approval_if_required(
        db,
        principal,
        purpose="detokenize",
        target_resource_id=rec.token,
        approval_id=req.approval_id,
    ):
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action="vault.detokenize",
            resource_type="vault_record",
            resource_id=rec.token,
            city_id=rec.city_id,
            station_id=rec.station_id,
            reason=clean_reason,
            outcome="denied",
            details={"deny_code": "APPROVAL_REQUIRED"},
        )
        raise _error(
            "APPROVAL_REQUIRED",
            "Viewing full PII requires an approved access ticket",
            status.HTTP_403_FORBIDDEN,
        )

    # Step 5: Decrypt via versioned KMS key and record audit + anomaly check
    _, plaintext = _vault().detokenize(db, token=req.token)
    audit_row, _ = record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="vault.detokenize",
        resource_type="vault_record",
        resource_id=rec.token,
        city_id=rec.city_id,
        station_id=rec.station_id,
        reason=clean_reason,
        outcome="allowed",
        details={"field_type": rec.field_type, "key_version": rec.key_version, "approval_id": req.approval_id},
    )
    return DetokenizeResponse(
        token=rec.token,
        type=rec.field_type,
        value=plaintext,
        audit_id=audit_row.event_id,
    )


@router.post("/vault/keys/rotate", tags=["vault"])
def rotate_kms_key(
    req: KeyRotateRequest,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = _vault().rotate_key(db, reencrypt_existing=req.reencrypt_existing)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="config.kms_rotate",
        resource_type="kms",
        resource_id=str(result["active_version"]),
        reason="scheduled_or_manual_key_rotation",
        outcome="allowed",
        details=result,
    )
    return result


# ---------------------------------------------------------------------------
# 2. PII Redactor API & Pre-LLM Redaction Guard
# ---------------------------------------------------------------------------


@router.post("/redactor/redact", response_model=RedactResponse, tags=["redactor"])
def redact_text(
    req: RedactRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
) -> RedactResponse:
    res = _redactor.redact(req.text)
    return RedactResponse(
        redacted_text=res.redacted_text,
        entities=[
            RedactEntityOut(entity_type=e.entity_type, placeholder=e.placeholder, start=e.start, end=e.end)
            for e in res.entities
        ],
        mapping=res.mapping,
    )


@router.post("/redactor/restore", tags=["redactor"])
def restore_text(
    req: RestoreRequest,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.OPS)),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    restored = _redactor.restore(req.redacted_text, req.mapping)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="redactor.restore",
        resource_type="text",
        resource_id=f"placeholders:{len(req.mapping)}",
        reason=req.reason,
        outcome="allowed",
    )
    return {"restored_text": restored}


@router.post("/llm/safe-chat", tags=["llm"])
def safe_llm_chat(
    req: SafeLLMChatRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
) -> dict[str, Any]:
    """Contract v1 guard: ALL outbound LLM prompts MUST pass PIIRedactor first."""
    redacted = _redactor.redact(req.text)
    settings = get_settings()
    return {
        "model": settings.llm_model,
        "base_url": settings.llm_base_url,
        "outbound_prompt": redacted.redacted_text,
        "redacted_entity_count": len(redacted.entities),
        "reply": f"[mock-llm] 已收到脱敏文本：{redacted.redacted_text}",
    }


# ---------------------------------------------------------------------------
# 3. Candidates & Dialogues (Contract v1 integration + RBAC/Scope + Export)
# ---------------------------------------------------------------------------


@router.post("/candidates", response_model=CandidateOut, tags=["candidates"])
def create_candidate(
    req: CandidateCreateRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
    db: Session = Depends(get_db),
) -> CandidateOut:
    enforce_scope_or_403(
        db,
        principal,
        city_id=req.city_id,
        station_id=req.station_id,
        action="candidate.create",
        resource_type="candidate",
        resource_id="new",
    )
    cand_id = str(uuid.uuid4())
    now = utcnow()
    minor = is_minor_birth_ym(req.birth_ym, now=now)
    ret_until = compute_retention_until(is_minor=minor, status="new", now=now)

    vault = _vault()
    name_tok = vault.tokenize(
        db, field_type="name", value=req.name, candidate_id=cand_id, city_id=req.city_id, station_id=req.station_id
    )
    phone_tok = vault.tokenize(
        db, field_type="phone", value=req.phone, candidate_id=cand_id, city_id=req.city_id, station_id=req.station_id
    )

    cand = CandidateRecord(
        id=cand_id,
        name_token=name_tok.token,
        phone_token=phone_tok.token,
        birth_ym=req.birth_ym,
        area_text=req.area_text,
        job_type=req.job_type,
        has_ebike=req.has_ebike,
        start_text=req.start_text,
        experience_text=req.experience_text,
        health_cert=req.health_cert,
        source_channel=req.source_channel,
        city_id=req.city_id,
        station_id=req.station_id,
        status="new",
        consent_version=req.consent_version,
        consent_at=now,
        retention_until=ret_until,
        is_minor=minor,
        anonymized=False,
    )
    db.add(cand)
    consent = ConsentRecord(
        id=f"cns_{uuid.uuid4().hex[:16]}",
        candidate_id=cand_id,
        consent_version=req.consent_version,
        consent_at=now,
        channel=req.source_channel,
        status="granted",
    )
    db.add(consent)
    db.commit()
    db.refresh(cand)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="candidate.create",
        resource_type="candidate",
        resource_id=cand.id,
        city_id=cand.city_id,
        station_id=cand.station_id,
        outcome="allowed",
        details={"is_minor": minor},
    )
    return CandidateOut(
        id=cand.id,
        name_token=cand.name_token,
        phone_token=cand.phone_token,
        name_masked=name_tok.masked_value,
        phone_masked=phone_tok.masked_value,
        birth_ym=cand.birth_ym,
        area_text=cand.area_text,
        job_type=cand.job_type,
        has_ebike=cand.has_ebike,
        start_text=cand.start_text,
        experience_text=cand.experience_text,
        health_cert=cand.health_cert,
        source_channel=cand.source_channel,
        city_id=cand.city_id,
        station_id=cand.station_id,
        status=cand.status,
        consent_version=cand.consent_version,
        consent_at=cand.consent_at,
        retention_until=cand.retention_until,
        is_minor=cand.is_minor,
        anonymized=cand.anonymized,
        created_at=cand.created_at,
        updated_at=cand.updated_at,
    )


@router.get("/candidates/{candidate_id}", response_model=CandidateOut, tags=["candidates"])
def get_candidate(
    candidate_id: str,
    principal: StaffPrincipal = Depends(get_current_staff),
    db: Session = Depends(get_db),
) -> CandidateOut:
    cand = db.get(CandidateRecord, candidate_id)
    if cand is None:
        raise _error("CANDIDATE_NOT_FOUND", "Candidate not found", status.HTTP_404_NOT_FOUND)

    enforce_scope_or_403(
        db,
        principal,
        city_id=cand.city_id,
        station_id=cand.station_id,
        action="candidate.view",
        resource_type="candidate",
        resource_id=cand.id,
    )
    name_rec = db.get(VaultRecord, cand.name_token)
    phone_rec = db.get(VaultRecord, cand.phone_token)

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="candidate.view",
        resource_type="candidate",
        resource_id=cand.id,
        city_id=cand.city_id,
        station_id=cand.station_id,
        outcome="allowed",
    )
    return CandidateOut(
        id=cand.id,
        name_token=cand.name_token,
        phone_token=cand.phone_token,
        name_masked=name_rec.masked_value if name_rec else "[ANONYMIZED]",
        phone_masked=phone_rec.masked_value if phone_rec else "[ANONYMIZED]",
        birth_ym=cand.birth_ym,
        area_text=cand.area_text,
        job_type=cand.job_type,
        has_ebike=cand.has_ebike,
        start_text=cand.start_text,
        experience_text=cand.experience_text,
        health_cert=cand.health_cert,
        source_channel=cand.source_channel,
        city_id=cand.city_id,
        station_id=cand.station_id,
        status=cand.status,
        consent_version=cand.consent_version,
        consent_at=cand.consent_at,
        retention_until=cand.retention_until,
        is_minor=cand.is_minor,
        anonymized=cand.anonymized,
        created_at=cand.created_at,
        updated_at=cand.updated_at,
    )


@router.post("/candidates/{candidate_id}/export", tags=["candidates"])
def export_candidate(
    candidate_id: str,
    req: ExportCandidateRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cand = db.get(CandidateRecord, candidate_id)
    if cand is None:
        raise _error("CANDIDATE_NOT_FOUND", "Candidate not found", status.HTTP_404_NOT_FOUND)
    enforce_scope_or_403(
        db,
        principal,
        city_id=cand.city_id,
        station_id=cand.station_id,
        action="data.export",
        resource_type="candidate",
        resource_id=cand.id,
    )
    if not verify_approval_if_required(
        db,
        principal,
        purpose="export",
        target_resource_id=cand.id,
        approval_id=req.approval_id,
    ):
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action="data.export",
            resource_type="candidate",
            resource_id=cand.id,
            city_id=cand.city_id,
            station_id=cand.station_id,
            reason=req.reason or "",
            outcome="denied",
            details={"deny_code": "APPROVAL_REQUIRED"},
        )
        raise _error("APPROVAL_REQUIRED", "Export requires an approved ticket", status.HTTP_403_FORBIDDEN)

    audit_row, alert = record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="data.export",
        resource_type="candidate",
        resource_id=cand.id,
        city_id=cand.city_id,
        station_id=cand.station_id,
        reason=req.reason or "approved_export",
        outcome="allowed",
    )
    return {
        "candidate_id": cand.id,
        "audit_id": audit_row.event_id,
        "anomaly_alert_id": alert.id if alert else None,
        "data": {
            "id": cand.id,
            "area_text": cand.area_text,
            "job_type": cand.job_type,
            "status": cand.status,
            "city_id": cand.city_id,
            "station_id": cand.station_id,
        },
    }


@router.post("/dialogues", tags=["candidates"])
def create_dialogue(
    req: DialogueCreateRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.ADMIN, Role.OPS, Role.STATION_MANAGER, Role.RECRUITER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    redacted = _redactor.redact(req.text)
    now = utcnow()
    dlg = DialogueRecord(
        id=f"dlg_{uuid.uuid4().hex[:16]}",
        candidate_id=req.candidate_id,
        session_id=req.session_id,
        redacted_content=redacted.redacted_text,
        retention_until=now + timedelta(days=settings.retention_dialogue_days),
        is_deleted=False,
    )
    db.add(dlg)
    db.commit()
    db.refresh(dlg)
    return {"id": dlg.id, "redacted_content": dlg.redacted_content, "retention_until": dlg.retention_until.isoformat()}


# ---------------------------------------------------------------------------
# 4. Approvals for Full PII View & Export
# ---------------------------------------------------------------------------


@router.post("/approvals", tags=["approvals"])
def create_approval(
    req: ApprovalCreateRequest,
    principal: StaffPrincipal = Depends(
        require_roles(Role.RECRUITER, Role.STATION_MANAGER, Role.OPS, Role.ADMIN)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ticket = AccessApproval(
        id=f"apr_{uuid.uuid4().hex[:16]}",
        requester_id=principal.actor_id,
        requester_role=principal.role.value,
        purpose=req.purpose,
        target_resource_id=req.target_resource_id,
        city_id=req.city_id,
        station_id=req.station_id,
        reason=req.reason,
        status="pending",
    )
    db.add(ticket)
    db.commit()
    db.refresh(ticket)
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action="approval.request",
        resource_type="access_approval",
        resource_id=ticket.id,
        city_id=req.city_id,
        station_id=req.station_id,
        reason=req.reason,
        outcome="allowed",
    )
    return {"id": ticket.id, "status": ticket.status}


@router.post("/approvals/{approval_id}/decision", tags=["approvals"])
def decide_approval(
    approval_id: str,
    req: ApprovalDecisionRequest,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.OPS)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ticket = db.get(AccessApproval, approval_id)
    if ticket is None:
        raise _error("APPROVAL_NOT_FOUND", "Approval ticket not found", status.HTTP_404_NOT_FOUND)
    enforce_scope_or_403(
        db,
        principal,
        city_id=ticket.city_id,
        station_id=ticket.station_id,
        action="approval.decide",
        resource_type="access_approval",
        resource_id=ticket.id,
    )
    now = utcnow()
    ticket.status = req.decision
    ticket.decided_by = principal.actor_id
    ticket.decided_at = now
    if req.decision == "approved":
        ticket.expires_at = now + timedelta(hours=req.valid_hours)
    db.commit()
    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action=f"approval.{req.decision}",
        resource_type="access_approval",
        resource_id=ticket.id,
        city_id=ticket.city_id,
        station_id=ticket.station_id,
        outcome="allowed",
    )
    return {"id": ticket.id, "status": ticket.status, "expires_at": ticket.expires_at.isoformat() if ticket.expires_at else None}


# ---------------------------------------------------------------------------
# 5. Audit Logs, Hash-Chain Verification & Anomaly Alerts
# ---------------------------------------------------------------------------


@router.get("/audit/logs", tags=["audit"])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    action: str | None = None,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.AUDITOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    q = db.query(AuditLog).order_by(AuditLog.seq.asc())
    if action:
        q = q.filter(AuditLog.action == action)
    rows = q.limit(limit).all()
    return {
        "count": len(rows),
        "items": [
            {
                "seq": r.seq,
                "event_id": r.event_id,
                "ts": r.ts,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "action": r.action,
                "resource_type": r.resource_type,
                "resource_id": r.resource_id,
                "reason": r.reason,
                "outcome": r.outcome,
                "prev_hash": r.prev_hash,
                "record_hash": r.record_hash,
                "retain_until": r.retain_until,
            }
            for r in rows
        ],
    }


@router.get("/audit/verify", tags=["audit"])
def verify_audit_endpoint(
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.AUDITOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return verify_audit_chain(db)


@router.get("/audit/alerts", tags=["audit"])
def list_audit_alerts(
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.AUDITOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.query(AuditAlert).order_by(AuditAlert.created_at.desc()).all()
    return {
        "count": len(rows),
        "items": [
            {
                "id": a.id,
                "actor_id": a.actor_id,
                "alert_type": a.alert_type,
                "event_count": a.event_count,
                "window_seconds": a.window_seconds,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ],
    }


# ---------------------------------------------------------------------------
# 6. Retention Cleanup, Consent Records & PIPL Rights Requests
# ---------------------------------------------------------------------------


@router.post("/retention/run", tags=["retention"])
def trigger_retention_cleanup(
    req: RetentionRunRequest,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return run_retention_cleanup(
        db,
        _vault(),
        as_of=req.as_of,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
    )


@router.get("/retention/deletions", tags=["retention"])
def list_deletion_records(
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.AUDITOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.query(DeletionRecord).order_by(DeletionRecord.deleted_at.desc()).all()
    return {
        "count": len(rows),
        "items": [
            {
                "id": d.id,
                "candidate_id": d.candidate_id,
                "trigger": d.trigger,
                "action_taken": d.action_taken,
                "affected_tables": d.affected_tables,
                "deleted_by": d.deleted_by,
                "deleted_at": d.deleted_at.isoformat(),
            }
            for d in rows
        ],
    }


@router.post("/consents", tags=["rights"])
def record_consent(
    req: ConsentCreateRequest,
    db: Session = Depends(get_db),
    candidate: CandidatePrincipal = Depends(get_current_candidate),
) -> dict[str, Any]:
    if candidate.candidate_id != req.candidate_id:
        raise _error("FORBIDDEN_CANDIDATE", "Cannot submit consent for another candidate", status.HTTP_403_FORBIDDEN)
    now = utcnow()
    rec = ConsentRecord(
        id=f"cns_{uuid.uuid4().hex[:16]}",
        candidate_id=req.candidate_id,
        consent_version=req.consent_version,
        consent_at=now,
        channel=req.channel,
        status="granted",
    )
    db.add(rec)
    db.commit()
    record_audit_event(
        db,
        actor_id=candidate.candidate_id,
        actor_role="candidate",
        action="consent.grant",
        resource_type="consent",
        resource_id=rec.id,
        outcome="allowed",
        details={"version": req.consent_version, "channel": req.channel},
    )
    return {
        "id": rec.id,
        "candidate_id": rec.candidate_id,
        "consent_version": rec.consent_version,
        "consent_at": rec.consent_at.isoformat(),
        "channel": rec.channel,
        "status": rec.status,
    }


@router.get("/consents/{candidate_id}", tags=["rights"])
def get_consents(
    candidate_id: str,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.AUDITOR, Role.OPS)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.query(ConsentRecord).filter(ConsentRecord.candidate_id == candidate_id).all()
    return {
        "candidate_id": candidate_id,
        "items": [
            {
                "id": r.id,
                "consent_version": r.consent_version,
                "consent_at": r.consent_at.isoformat(),
                "channel": r.channel,
                "status": r.status,
                "withdrawn_at": r.withdrawn_at.isoformat() if r.withdrawn_at else None,
            }
            for r in rows
        ],
    }


@router.post("/rights/withdraw-consent", tags=["rights"])
def withdraw_consent_endpoint(
    req: WithdrawConsentRequest,
    candidate: CandidatePrincipal = Depends(get_current_candidate),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if candidate.candidate_id != req.candidate_id:
        raise _error("FORBIDDEN_CANDIDATE", "Cannot withdraw consent for another candidate", status.HTTP_403_FORBIDDEN)
    return withdraw_candidate_consent(
        db,
        _vault(),
        candidate_id=req.candidate_id,
        actor_id=candidate.candidate_id,
        actor_role="candidate",
    )


@router.post("/rights/requests", tags=["rights"])
def create_rights_request(
    req: RightsRequestCreate,
    candidate: CandidatePrincipal = Depends(get_current_candidate),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if candidate.candidate_id != req.candidate_id:
        raise _error("FORBIDDEN_CANDIDATE", "Cannot submit rights request for another candidate", status.HTTP_403_FORBIDDEN)
    now = utcnow()
    sla_days = 1 if req.request_type == "delete" else 15
    rr = RightsRequest(
        id=f"dsr_{uuid.uuid4().hex[:16]}",
        candidate_id=req.candidate_id,
        request_type=req.request_type,
        payload_json=json.dumps(req.payload, ensure_ascii=False),
        status="open",
        sla_due_at=now + timedelta(days=sla_days),
    )
    db.add(rr)
    db.commit()
    record_audit_event(
        db,
        actor_id=candidate.candidate_id,
        actor_role="candidate",
        action=f"rights.request_{req.request_type}",
        resource_type="rights_request",
        resource_id=rr.id,
        outcome="allowed",
    )
    return {
        "id": rr.id,
        "candidate_id": rr.candidate_id,
        "request_type": rr.request_type,
        "status": rr.status,
        "sla_due_at": rr.sla_due_at.isoformat(),
    }


@router.get("/rights/requests/{request_id}", tags=["rights"])
def get_rights_request(
    request_id: str,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.OPS, Role.AUDITOR)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rr = db.get(RightsRequest, request_id)
    if rr is None:
        raise _error("RIGHTS_REQUEST_NOT_FOUND", "Rights request not found", status.HTTP_404_NOT_FOUND)
    return {
        "id": rr.id,
        "candidate_id": rr.candidate_id,
        "request_type": rr.request_type,
        "status": rr.status,
        "sla_due_at": rr.sla_due_at.isoformat(),
        "processed_by": rr.processed_by,
        "processed_at": rr.processed_at.isoformat() if rr.processed_at else None,
        "resolution_note": rr.resolution_note,
    }


@router.post("/rights/requests/{request_id}/process", tags=["rights"])
def process_rights_request(
    request_id: str,
    req: RightsRequestProcess,
    principal: StaffPrincipal = Depends(require_roles(Role.ADMIN, Role.OPS)),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rr = db.get(RightsRequest, request_id)
    if rr is None:
        raise _error("RIGHTS_REQUEST_NOT_FOUND", "Rights request not found", status.HTTP_404_NOT_FOUND)
    now = utcnow()
    cand = db.get(CandidateRecord, rr.candidate_id)
    result_payload: dict[str, Any] = {}

    if req.status == "completed" and cand is not None:
        if rr.request_type == "delete":
            drec = purge_candidate_pii(
                db,
                _vault(),
                candidate=cand,
                trigger="dsr_delete",
                actor_id=principal.actor_id,
                actor_role=principal.role.value,
                now=now,
            )
            result_payload["deletion_record_id"] = drec.id
        elif rr.request_type == "rectify":
            patch = json.loads(rr.payload_json or "{}")
            if "area_text" in patch:
                cand.area_text = str(patch["area_text"])[:255]
            if "start_text" in patch:
                cand.start_text = str(patch["start_text"])[:128]
            cand.updated_at = now
            result_payload["rectified_fields"] = sorted(patch.keys())
        elif rr.request_type in {"view", "export"}:
            result_payload["copy"] = {
                "id": cand.id,
                "birth_ym": cand.birth_ym,
                "area_text": cand.area_text,
                "job_type": cand.job_type,
                "status": cand.status,
                "consent_version": cand.consent_version,
                "retention_until": cand.retention_until.isoformat(),
            }

    rr.status = req.status
    rr.processed_by = principal.actor_id
    rr.processed_at = now
    rr.resolution_note = req.resolution_note
    db.commit()

    record_audit_event(
        db,
        actor_id=principal.actor_id,
        actor_role=principal.role.value,
        action=f"rights.{rr.request_type}",
        resource_type="rights_request",
        resource_id=rr.id,
        outcome="allowed",
        reason=req.resolution_note,
        details={"status": req.status},
    )
    return {
        "id": rr.id,
        "status": rr.status,
        "processed_at": now.isoformat(),
        "result": result_payload,
    }
