from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable

import jwt
from fastapi import Depends, HTTPException, Header, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.models import AccessApproval
from app.db.session import get_db
from app.security.audit import record_audit_event


class Role(str, Enum):
    RECRUITER = "recruiter"
    STATION_MANAGER = "station_manager"
    OPS = "ops"
    ADMIN = "admin"
    AUDITOR = "auditor"


@dataclass(frozen=True)
class StaffPrincipal:
    actor_id: str
    role: Role
    city_ids: tuple[str, ...]
    station_ids: tuple[str, ...]


@dataclass(frozen=True)
class CandidatePrincipal:
    candidate_id: str
    session_id: str


def create_staff_jwt(
    *,
    actor_id: str,
    role: Role | str,
    city_ids: list[str] | None = None,
    station_ids: list[str] | None = None,
    expires_minutes: int = 120,
) -> str:
    settings = get_settings()
    role_val = role.value if isinstance(role, Role) else str(role)
    now = datetime.now(timezone.utc)
    payload = {
        "sub": actor_id,
        "role": role_val,
        "city_ids": city_ids or [],
        "station_ids": station_ids or [],
        "type": "staff",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def create_candidate_session_token(
    *,
    candidate_id: str,
    session_id: str,
    expires_minutes: int = 120,
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": candidate_id,
        "sid": session_id,
        "type": "candidate_session",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
    }
    return jwt.encode(payload, settings.session_token_secret, algorithm=settings.jwt_algorithm)


def get_current_staff(authorization: str | None = Header(default=None)) -> StaffPrincipal:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Missing or malformed Bearer JWT"},
        )
    token = authorization.split(" ", 1)[1].strip()
    settings = get_settings()
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_TOKEN", "message": f"Invalid staff JWT: {exc}"},
        ) from exc

    if payload.get("type") != "staff":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_TOKEN_TYPE", "message": "Token is not a staff JWT"},
        )
    try:
        role = Role(payload["role"])
    except (KeyError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "INVALID_ROLE", "message": "Unknown staff role"},
        ) from exc

    return StaffPrincipal(
        actor_id=str(payload["sub"]),
        role=role,
        city_ids=tuple(payload.get("city_ids") or []),
        station_ids=tuple(payload.get("station_ids") or []),
    )


def get_current_candidate(x_session_token: str | None = Header(default=None)) -> CandidatePrincipal:
    if not x_session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "SESSION_REQUIRED", "message": "Missing X-Session-Token header"},
        )
    settings = get_settings()
    try:
        payload = jwt.decode(
            x_session_token.strip(),
            settings.session_token_secret,
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_SESSION", "message": f"Invalid candidate session token: {exc}"},
        ) from exc
    if payload.get("type") != "candidate_session":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_SESSION_TYPE", "message": "Not a candidate session token"},
        )
    return CandidatePrincipal(candidate_id=str(payload["sub"]), session_id=str(payload["sid"]))


def require_roles(*allowed_roles: Role) -> Callable[..., StaffPrincipal]:
    allowed = set(allowed_roles)

    def _dependency(
        principal: StaffPrincipal = Depends(get_current_staff),
        db: Session = Depends(get_db),
    ) -> StaffPrincipal:
        if principal.role not in allowed:
            record_audit_event(
                db,
                actor_id=principal.actor_id,
                actor_role=principal.role.value,
                action="rbac.role_check",
                resource_type="endpoint",
                resource_id=",".join(sorted(r.value for r in allowed)),
                outcome="denied",
                reason="role_not_permitted",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "code": "FORBIDDEN_ROLE",
                    "message": f"Role '{principal.role.value}' is not permitted for this operation",
                },
            )
        return principal

    return _dependency


def check_data_scope(
    principal: StaffPrincipal,
    *,
    city_id: str | None,
    station_id: str | None,
) -> bool:
    """
    Scope rules:
      - admin: global access
      - auditor: global read access for audit logs only; for business data scoped if city_ids/station_ids set, else denied on business PII
      - ops: must match city_id in principal.city_ids (and station_id if restricted)
      - station_manager: must match BOTH city_id and station_id
      - recruiter: must match BOTH city_id and station_id
    """
    if principal.role == Role.ADMIN:
        return True
    if principal.role == Role.OPS:
        if city_id and city_id not in principal.city_ids:
            return False
        if principal.station_ids and station_id and station_id not in principal.station_ids:
            return False
        return bool(principal.city_ids)
    if principal.role in {Role.STATION_MANAGER, Role.RECRUITER}:
        if city_id and city_id not in principal.city_ids:
            return False
        if station_id and station_id not in principal.station_ids:
            return False
        return bool(principal.city_ids and principal.station_ids)
    if principal.role == Role.AUDITOR:
        if city_id and principal.city_ids and city_id not in principal.city_ids:
            return False
        if station_id and principal.station_ids and station_id not in principal.station_ids:
            return False
        return bool(principal.city_ids or principal.station_ids)
    return False


def enforce_scope_or_403(
    db: Session,
    principal: StaffPrincipal,
    *,
    city_id: str | None,
    station_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str,
) -> None:
    if not check_data_scope(principal, city_id=city_id, station_id=station_id):
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role.value,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            city_id=city_id,
            station_id=station_id,
            outcome="denied",
            reason="cross_scope_access_denied",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "FORBIDDEN_SCOPE",
                "message": "Cross-city or cross-station data access is denied",
            },
        )


def verify_approval_if_required(
    db: Session,
    principal: StaffPrincipal,
    *,
    purpose: str,
    target_resource_id: str,
    approval_id: str | None,
) -> bool:
    """Admin is pre-authorized (still requires reason); other allowed roles require an approved ticket."""
    if principal.role == Role.ADMIN:
        return True
    if not approval_id:
        return False
    ticket = db.get(AccessApproval, approval_id)
    if ticket is None or ticket.status != "approved":
        return False
    if ticket.requester_id != principal.actor_id or ticket.purpose != purpose:
        return False
    if ticket.target_resource_id not in {"*", target_resource_id}:
        return False
    if ticket.expires_at is not None:
        exp = ticket.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc):
            return False
    return True
