from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timezone
from typing import Literal

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

from app.db.models import VaultRecord, utcnow
from app.security.kms import KMSProvider

PIIFieldType = Literal["phone", "name", "id_card", "bank_card", "address"]
VALID_PII_TYPES: set[str] = {"phone", "name", "id_card", "bank_card", "address"}


def mask_pii(field_type: str, value: str) -> str:
    """Contract-compliant masking: phone -> 138****8000, name -> 王**, etc."""
    cleaned = value.strip()
    if not cleaned:
        return "***"
    if field_type == "phone":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) >= 7:
            return f"{digits[:3]}****{digits[-4:]}"
        return "***"
    if field_type == "name":
        return f"{cleaned[0]}**"
    if field_type == "id_card":
        compact = re.sub(r"[\s\-]", "", cleaned)
        if len(compact) >= 10:
            return f"{compact[:6]}{'*' * (len(compact) - 10)}{compact[-4:]}"
        return "***"
    if field_type == "bank_card":
        digits = re.sub(r"\D", "", cleaned)
        if len(digits) >= 10:
            return f"{digits[:6]}****{digits[-4:]}"
        return "***"
    if field_type == "address":
        if len(cleaned) <= 6:
            return cleaned[:2] + "****"
        return cleaned[:6] + "****"
    return "***"


def _build_aad(token: str, field_type: str, key_version: str) -> bytes:
    return f"{token}|{field_type}|{key_version}".encode("utf-8")


def _compute_blind_hmac(hmac_key: bytes, field_type: str, value: str) -> str:
    normalized = value.strip()
    if field_type in {"phone", "bank_card"}:
        normalized = re.sub(r"\D", "", normalized)
    elif field_type == "id_card":
        normalized = re.sub(r"[\s\-]", "", normalized).upper()
    msg = f"{field_type}:{normalized}".encode("utf-8")
    return hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()


class VaultService:
    """Field-level AES-256-GCM PII vault backed by pluggable KMS."""

    def __init__(self, kms: KMSProvider) -> None:
        self.kms = kms

    def tokenize(
        self,
        db: Session,
        *,
        field_type: str,
        value: str,
        candidate_id: str | None = None,
        city_id: str | None = None,
        station_id: str | None = None,
    ) -> VaultRecord:
        if field_type not in VALID_PII_TYPES:
            raise ValueError(f"Unsupported PII type: {field_type}")
        clean_val = value.strip()
        if not clean_val:
            raise ValueError("PII value must not be empty")

        hmac_digest = _compute_blind_hmac(self.kms.get_hmac_key(), field_type, clean_val)
        token = f"tok_{field_type}_{secrets.token_hex(12)}"
        km = self.kms.get_active_key()
        nonce = secrets.token_bytes(12)
        aad = _build_aad(token, field_type, km.version)
        ct = AESGCM(km.raw_key).encrypt(nonce, clean_val.encode("utf-8"), aad)

        rec = VaultRecord(
            token=token,
            field_type=field_type,
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            key_version=km.version,
            value_hmac=hmac_digest,
            masked_value=mask_pii(field_type, clean_val),
            candidate_id=candidate_id,
            city_id=city_id,
            station_id=station_id,
            is_deleted=False,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    def detokenize(self, db: Session, *, token: str) -> tuple[VaultRecord, str]:
        rec = db.get(VaultRecord, token)
        if rec is None or rec.is_deleted:
            raise LookupError("Vault token not found or purged")

        km = self.kms.get_key(rec.key_version)
        nonce = base64.b64decode(rec.nonce_b64)
        ct = base64.b64decode(rec.ciphertext_b64)
        aad = _build_aad(rec.token, rec.field_type, rec.key_version)
        plaintext = AESGCM(km.raw_key).decrypt(nonce, ct, aad).decode("utf-8")
        return rec, plaintext

    def rotate_key(self, db: Session, *, reencrypt_existing: bool = False) -> dict[str, object]:
        new_km = self.kms.rotate_key()
        reencrypted = 0
        if reencrypt_existing:
            rows = db.query(VaultRecord).filter(VaultRecord.is_deleted.is_(False)).all()
            for rec in rows:
                if rec.key_version == new_km.version:
                    continue
                old_km = self.kms.get_key(rec.key_version)
                old_aad = _build_aad(rec.token, rec.field_type, rec.key_version)
                plaintext = AESGCM(old_km.raw_key).decrypt(
                    base64.b64decode(rec.nonce_b64),
                    base64.b64decode(rec.ciphertext_b64),
                    old_aad,
                )
                new_nonce = secrets.token_bytes(12)
                new_aad = _build_aad(rec.token, rec.field_type, new_km.version)
                new_ct = AESGCM(new_km.raw_key).encrypt(new_nonce, plaintext, new_aad)
                rec.ciphertext_b64 = base64.b64encode(new_ct).decode("ascii")
                rec.nonce_b64 = base64.b64encode(new_nonce).decode("ascii")
                rec.key_version = new_km.version
                rec.updated_at = utcnow()
                reencrypted += 1
            db.commit()
        return {
            "active_version": new_km.version,
            "all_versions": self.kms.list_versions(),
            "reencrypted_count": reencrypted,
        }

    def purge_by_candidate(self, db: Session, candidate_id: str, now: datetime | None = None) -> int:
        ts = now or utcnow()
        rows = (
            db.query(VaultRecord)
            .filter(VaultRecord.candidate_id == candidate_id, VaultRecord.is_deleted.is_(False))
            .all()
        )
        count = 0
        for rec in rows:
            # Cryptographic erasure: overwrite ciphertext/nonce/hmac & mark deleted
            rec.ciphertext_b64 = ""
            rec.nonce_b64 = ""
            rec.value_hmac = "0" * 64
            rec.masked_value = "[PURGED]"
            rec.is_deleted = True
            rec.deleted_at = ts
            rec.updated_at = ts
            count += 1
        db.flush()
        return count
