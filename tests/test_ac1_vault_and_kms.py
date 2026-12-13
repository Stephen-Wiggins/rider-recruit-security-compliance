from __future__ import annotations

import sqlite3
from tests.conftest import auth_header
from app.security.rbac import Role


def test_ac1_tokenize_detokenize_no_plaintext_in_db_and_key_rotation(env_ctx):
    client = env_ctx["client"]
    db_path = env_ctx["db_path"]
    admin_hdr = auth_header("admin_1", Role.ADMIN)

    secret_phone = "13800138000"
    secret_name = "王建国"
    secret_id = "11010119900101123X"

    # 1. Tokenize phone, name, id_card under KMS v1
    r_phone = client.post(
        "/api/v1/vault/tokenize",
        json={"type": "phone", "value": secret_phone, "city_id": "city_bj", "station_id": "st_bj_01"},
        headers=admin_hdr,
    )
    assert r_phone.status_code == 200
    d_phone = r_phone.json()
    assert d_phone["masked"] == "138****8000"
    assert d_phone["key_version"] == "v1"
    tok_phone = d_phone["token"]

    r_name = client.post(
        "/api/v1/vault/tokenize",
        json={"type": "name", "value": secret_name, "city_id": "city_bj", "station_id": "st_bj_01"},
        headers=admin_hdr,
    )
    assert r_name.status_code == 200
    assert r_name.json()["masked"] == "王**"
    tok_name = r_name.json()["token"]

    r_id = client.post(
        "/api/v1/vault/tokenize",
        json={"type": "id_card", "value": secret_id, "city_id": "city_bj", "station_id": "st_bj_01"},
        headers=admin_hdr,
    )
    assert r_id.status_code == 200
    tok_id = r_id.json()["token"]

    # 2. Direct raw SQL inspection: assert ZERO plaintext exists anywhere in vault_records table
    conn = sqlite3.connect(str(db_path))
    rows = conn.execute("SELECT * FROM vault_records").fetchall()
    conn.close()
    assert len(rows) == 3
    raw_dump = repr(rows)
    assert secret_phone not in raw_dump
    assert secret_name not in raw_dump
    assert secret_id not in raw_dump

    # 3. Rotate KMS key (v1 -> v2) without re-encrypting existing rows
    r_rot = client.post("/api/v1/vault/keys/rotate", json={"reencrypt_existing": False}, headers=admin_hdr)
    assert r_rot.status_code == 200
    assert r_rot.json()["active_version"] == "v2"
    assert r_rot.json()["all_versions"] == ["v1", "v2"]

    # 4. Tokenize a new record under v2
    r_new = client.post(
        "/api/v1/vault/tokenize",
        json={"type": "phone", "value": "13912345678", "city_id": "city_bj", "station_id": "st_bj_01"},
        headers=admin_hdr,
    )
    assert r_new.status_code == 200
    assert r_new.json()["key_version"] == "v2"
    tok_v2 = r_new.json()["token"]

    # 5. Old v1 records MUST still detokenize cleanly after key rotation, AND new v2 record works
    for tok, expected in [(tok_phone, secret_phone), (tok_name, secret_name), (tok_id, secret_id), (tok_v2, "13912345678")]:
        det = client.post(
            "/api/v1/vault/detokenize",
            json={"token": tok, "reason": "interview_verification"},
            headers=admin_hdr,
        )
        assert det.status_code == 200
        assert det.json()["value"] == expected
        assert det.json()["audit_id"].startswith("aud_")

    # 6. Rotate again with reencrypt_existing=True (v2 -> v3) and verify old tokens still decrypt
    r_rot2 = client.post("/api/v1/vault/keys/rotate", json={"reencrypt_existing": True}, headers=admin_hdr)
    assert r_rot2.status_code == 200
    assert r_rot2.json()["active_version"] == "v3"
    assert r_rot2.json()["reencrypted_count"] == 4

    det_after = client.post(
        "/api/v1/vault/detokenize",
        json={"token": tok_phone, "reason": "post_reencrypt_check"},
        headers=admin_hdr,
    )
    assert det_after.status_code == 200
    assert det_after.json()["value"] == secret_phone
