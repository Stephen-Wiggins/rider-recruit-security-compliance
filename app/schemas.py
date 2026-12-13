from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    code: str
    message: str


class TokenizeRequest(BaseModel):
    type: Literal["phone", "name", "id_card", "bank_card", "address"]
    value: str = Field(..., min_length=1, max_length=512)
    candidate_id: str | None = None
    city_id: str | None = None
    station_id: str | None = None


class TokenizeResponse(BaseModel):
    token: str
    type: str
    masked: str
    key_version: str


class DetokenizeRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=128)
    reason: str | None = Field(default=None, max_length=500)
    approval_id: str | None = None


class DetokenizeResponse(BaseModel):
    token: str
    type: str
    value: str
    audit_id: str


class KeyRotateRequest(BaseModel):
    reencrypt_existing: bool = False


class RedactRequest(BaseModel):
    text: str = Field(..., max_length=20000)


class RedactEntityOut(BaseModel):
    entity_type: str
    placeholder: str
    start: int
    end: int


class RedactResponse(BaseModel):
    redacted_text: str
    entities: list[RedactEntityOut]
    mapping: dict[str, str]


class RestoreRequest(BaseModel):
    redacted_text: str
    mapping: dict[str, str]
    reason: str = Field(..., min_length=1, max_length=500)


class CandidateCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    phone: str = Field(..., min_length=5, max_length=32)
    birth_ym: str = Field(..., pattern=r"^\d{4}-\d{2}$")
    area_text: str = Field(..., min_length=1, max_length=255)
    job_type: Literal["fulltime", "parttime", "undecided"] = "fulltime"
    has_ebike: bool | None = None
    start_text: str = ""
    experience_text: str = ""
    health_cert: Literal["none", "holding", "processing", "unknown"] = "unknown"
    source_channel: str = "qr_poster"
    city_id: str = Field(..., min_length=1, max_length=64)
    station_id: str = Field(..., min_length=1, max_length=64)
    consent_version: str = "v1.0"


class CandidateOut(BaseModel):
    id: str
    name_token: str
    phone_token: str
    name_masked: str
    phone_masked: str
    birth_ym: str
    area_text: str
    job_type: str
    has_ebike: bool | None
    start_text: str
    experience_text: str
    health_cert: str
    source_channel: str
    city_id: str
    station_id: str
    status: str
    consent_version: str
    consent_at: datetime
    retention_until: datetime
    is_minor: bool
    anonymized: bool
    created_at: datetime
    updated_at: datetime


class DialogueCreateRequest(BaseModel):
    candidate_id: str
    session_id: str
    text: str = Field(..., min_length=1, max_length=10000)


class ApprovalCreateRequest(BaseModel):
    purpose: Literal["detokenize", "export"]
    target_resource_id: str = Field(..., min_length=1, max_length=64)
    city_id: str
    station_id: str
    reason: str = Field(..., min_length=3, max_length=500)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    valid_hours: int = Field(default=24, ge=1, le=168)


class ConsentCreateRequest(BaseModel):
    candidate_id: str
    consent_version: str = Field(..., min_length=1, max_length=32)
    channel: str = Field(..., min_length=1, max_length=64)


class WithdrawConsentRequest(BaseModel):
    candidate_id: str
    reason: str = "candidate_withdrew_consent"


class RightsRequestCreate(BaseModel):
    candidate_id: str
    request_type: Literal["view", "rectify", "delete", "export"]
    payload: dict[str, Any] = Field(default_factory=dict)


class RightsRequestProcess(BaseModel):
    status: Literal["completed", "rejected"] = "completed"
    resolution_note: str = "processed"


class RetentionRunRequest(BaseModel):
    as_of: datetime | None = None


class ExportCandidateRequest(BaseModel):
    approval_id: str | None = None
    reason: str | None = None


class SafeLLMChatRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10000)
    use_mock: bool = True
