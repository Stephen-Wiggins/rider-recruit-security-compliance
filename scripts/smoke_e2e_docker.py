#!/usr/bin/env python3
"""
End-to-end live integration smoke test against `docker compose up` (PostgreSQL 16 + Valkey 7.2 + FastAPI).
Verifies AC1-AC6 over real HTTP and inspects PostgreSQL raw tables directly for zero plaintext.
"""
from __future__ import annotations

import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy import create_engine, text

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.security.rbac import Role, create_candidate_session_token, create_staff_jwt


def wait_for_health(base_url: str, timeout_sec: int = 45) -> None:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            r = httpx.get(f"{base_url}/health", timeout=2.0)
            if r.status_code == 200:
                print("HEALTH OK:", r.json())
                return
        except Exception:
            pass
        time.sleep(1.0)
    raise RuntimeError(f"Service did not become healthy within {timeout_sec}s")


def main() -> None:
    base_url = os.environ.get("SERVICE_URL", "http://127.0.0.1:8000")
    pg_url = os.environ.get(
        "DATABASE_URL",
        "postgresql+pg8000://rider:rider_dev_password_change_me@127.0.0.1:5432/rider_security",
    )
    wait_for_health(base_url)

    admin_hdr = {"Authorization": f"Bearer {create_staff_jwt(actor_id='ci_admin', role=Role.ADMIN)}"}
    auditor_hdr = {"Authorization": f"Bearer {create_staff_jwt(actor_id='ci_auditor', role=Role.AUDITOR)}"}
    rec_bj = {
        "Authorization": f"Bearer {create_staff_jwt(actor_id='ci_rec', role=Role.RECRUITER, city_ids=['city_bj'], station_ids=['st_bj_01'])}"
    }

    # 1. Create candidate (tokenizes PII in PostgreSQL)
    cand = httpx.post(
        f"{base_url}/api/v1/candidates",
        json={
            "name": "欧阳测试",
            "phone": "13800138999",
            "birth_ym": "1993-05",
            "area_text": "朝阳区望京街道",
            "city_id": "city_bj",
            "station_id": "st_bj_01",
        },
        headers=admin_hdr,
        timeout=10.0,
    )
    assert cand.status_code == 200, cand.text
    cdata = cand.json()
    assert cdata["phone_masked"] == "138****8999"
    assert cdata["name_masked"] == "欧**"

    # 2. Raw PostgreSQL query: confirm zero plaintext in vault_records
    eng = create_engine(pg_url)
    with eng.connect() as conn:
        rows = conn.execute(text("SELECT token, ciphertext_b64, masked_value FROM vault_records")).fetchall()
    assert len(rows) >= 2
    assert "13800138999" not in repr(rows)
    assert "欧阳测试" not in repr(rows)

    # 3. Rotate KMS key v1 -> v2 and verify old v1 token still decrypts
    rot = httpx.post(f"{base_url}/api/v1/vault/keys/rotate", json={"reencrypt_existing": False}, headers=admin_hdr, timeout=10.0)
    assert rot.status_code == 200
    assert rot.json()["active_version"] == "v2"

    det = httpx.post(
        f"{base_url}/api/v1/vault/detokenize",
        json={"token": cdata["phone_token"], "reason": "ci_live_pg_rotation_check"},
        headers=admin_hdr,
        timeout=10.0,
    )
    assert det.status_code == 200 and det.json()["value"] == "13800138999"

    # 4. AC3 denial checks (missing reason + auditor role)
    assert httpx.post(f"{base_url}/api/v1/vault/detokenize", json={"token": cdata["phone_token"], "reason": ""}, headers=admin_hdr, timeout=10.0).status_code == 422
    assert httpx.post(f"{base_url}/api/v1/vault/detokenize", json={"token": cdata["phone_token"], "reason": "no"}, headers=auditor_hdr, timeout=10.0).status_code == 403

    # 5. AC6 cross-city isolation
    cand_sh = httpx.post(
        f"{base_url}/api/v1/candidates",
        json={
            "name": "林测试",
            "phone": "13900139000",
            "birth_ym": "1991-08",
            "area_text": "浦东新区张江",
            "city_id": "city_sh",
            "station_id": "st_sh_01",
        },
        headers=admin_hdr,
        timeout=10.0,
    ).json()
    assert httpx.get(f"{base_url}/api/v1/candidates/{cand_sh['id']}", headers=rec_bj, timeout=10.0).status_code == 403

    # 6. AC5 immediate consent withdrawal + time-travel retention
    ch = {"X-Session-Token": create_candidate_session_token(candidate_id=cdata["id"], session_id="ci_sess")}
    w = httpx.post(f"{base_url}/api/v1/rights/withdraw-consent", json={"candidate_id": cdata["id"]}, headers=ch, timeout=10.0)
    assert w.status_code == 200 and w.json()["consent_status"] == "withdrawn"

    future_91d = (datetime.now(timezone.utc) + timedelta(days=91)).isoformat()
    ret = httpx.post(f"{base_url}/api/v1/retention/run", json={"as_of": future_91d}, headers=admin_hdr, timeout=10.0)
    assert ret.status_code == 200 and cand_sh["id"] in ret.json()["candidate_ids"]

    # 7. AC4 hash-chain verification over live PostgreSQL audit_logs
    v_ok = httpx.get(f"{base_url}/api/v1/audit/verify", headers=auditor_hdr, timeout=10.0).json()
    assert v_ok["valid"] is True and v_ok["checked_rows"] >= 6

    print(f"DOCKER LIVE POSTGRES 16 + VALKEY 7.2 E2E SMOKE PASSED! (audit_rows={v_ok['checked_rows']})")


if __name__ == "__main__":
    main()
