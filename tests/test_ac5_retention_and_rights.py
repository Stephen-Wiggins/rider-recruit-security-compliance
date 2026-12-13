from __future__ import annotations

from datetime import datetime, timedelta, timezone
from tests.conftest import auth_header, cand_header
from app.security.rbac import Role


def test_ac5_retention_time_travel_minor_24h_and_immediate_withdrawal(env_ctx):
    client = env_ctx["client"]
    admin_hdr = auth_header("admin_1", Role.ADMIN)
    auditor_hdr = auth_header("aud_1", Role.AUDITOR)

    # 1. Create adult unhired candidate (90d retention) + raw dialogue (30d retention)
    adult = client.post(
        "/api/v1/candidates",
        json={
            "name": "陈静",
            "phone": "13522223333",
            "birth_ym": "1992-04",
            "area_text": "浦东新区张江镇",
            "city_id": "city_sh",
            "station_id": "st_sh_01",
        },
        headers=admin_hdr,
    ).json()

    dlg = client.post(
        "/api/v1/dialogues",
        json={"candidate_id": adult["id"], "session_id": "s1", "text": "我叫陈静，手机 13522223333"},
        headers=admin_hdr,
    ).json()
    assert "13522223333" not in dlg["redacted_content"]

    # 2. Create minor candidate (< 18 years old -> 24h retention)
    now = datetime.now(timezone.utc)
    minor_year = now.year - 16
    minor = client.post(
        "/api/v1/candidates",
        json={
            "name": "小李",
            "phone": "13533334444",
            "birth_ym": f"{minor_year:04d}-06",
            "area_text": "海淀区学院路",
            "city_id": "city_bj",
            "station_id": "st_bj_01",
        },
        headers=admin_hdr,
    ).json()
    assert minor["is_minor"] is True

    # 3. Time-travel +25 hours: minor MUST be purged, adult & dialogue still retained
    t_25h = (now + timedelta(hours=25)).isoformat()
    run1 = client.post("/api/v1/retention/run", json={"as_of": t_25h}, headers=admin_hdr).json()
    assert minor["id"] in run1["candidate_ids"]
    assert adult["id"] not in run1["candidate_ids"]
    assert client.post(
        "/api/v1/vault/detokenize",
        json={"token": minor["phone_token"], "reason": "check_purged"},
        headers=admin_hdr,
    ).status_code == 404

    # 4. Time-travel +31 days: raw dialogue MUST be purged, adult candidate still retained
    t_31d = (now + timedelta(days=31)).isoformat()
    run2 = client.post("/api/v1/retention/run", json={"as_of": t_31d}, headers=admin_hdr).json()
    assert dlg["id"] in run2["dialogue_ids"]
    assert adult["id"] not in run2["candidate_ids"]

    # 5. Time-travel +91 days: unhired adult candidate MUST be anonymized & vault purged with deletion record
    t_91d = (now + timedelta(days=91)).isoformat()
    run3 = client.post("/api/v1/retention/run", json={"as_of": t_91d}, headers=admin_hdr).json()
    assert adult["id"] in run3["candidate_ids"]
    assert client.get(f"/api/v1/candidates/{adult['id']}", headers=admin_hdr).json()["anonymized"] is True
    assert client.post(
        "/api/v1/vault/detokenize",
        json={"token": adult["phone_token"], "reason": "check_purged"},
        headers=admin_hdr,
    ).status_code == 404

    # 6. Immediate consent withdrawal deletes another candidate right away (zero wait)
    c_withdraw = client.post(
        "/api/v1/candidates",
        json={
            "name": "刘洋",
            "phone": "13544445555",
            "birth_ym": "1994-09",
            "area_text": "天河区石牌街道",
            "city_id": "city_gz",
            "station_id": "st_gz_01",
        },
        headers=admin_hdr,
    ).json()

    w_res = client.post(
        "/api/v1/rights/withdraw-consent",
        json={"candidate_id": c_withdraw["id"]},
        headers=cand_header(c_withdraw["id"]),
    )
    assert w_res.status_code == 200
    assert w_res.json()["consent_status"] == "withdrawn"
    assert client.get(f"/api/v1/candidates/{c_withdraw['id']}", headers=admin_hdr).json()["anonymized"] is True
    assert client.post(
        "/api/v1/vault/detokenize",
        json={"token": c_withdraw["phone_token"], "reason": "post_withdrawal"},
        headers=admin_hdr,
    ).status_code == 404

    # Deletion records table MUST record all triggers
    deletions = client.get("/api/v1/retention/deletions", headers=auditor_hdr).json()["items"]
    triggers = {d["trigger"] for d in deletions}
    assert {"minor_24h", "dialogue_retention_expired", "retention_expired", "consent_withdrawn"}.issubset(triggers)


def test_pipl_rights_requests_view_rectify_export_delete(env_ctx):
    client = env_ctx["client"]
    admin_hdr = auth_header("admin_1", Role.ADMIN)

    cand = client.post(
        "/api/v1/candidates",
        json={
            "name": "高远",
            "phone": "13566667777",
            "birth_ym": "1996-02",
            "area_text": "武侯区科华北路",
            "city_id": "city_cd",
            "station_id": "st_cd_01",
        },
        headers=admin_hdr,
    ).json()
    ch = cand_header(cand["id"])

    # Rectify request -> processed
    req_rect = client.post(
        "/api/v1/rights/requests",
        json={"candidate_id": cand["id"], "request_type": "rectify", "payload": {"area_text": "高新区天府二街"}},
        headers=ch,
    ).json()
    proc_rect = client.post(
        f"/api/v1/rights/requests/{req_rect['id']}/process",
        json={"status": "completed", "resolution_note": "area_updated"},
        headers=admin_hdr,
    )
    assert proc_rect.status_code == 200
    assert client.get(f"/api/v1/candidates/{cand['id']}", headers=admin_hdr).json()["area_text"] == "高新区天府二街"

    # Export copy request -> processed
    req_exp = client.post(
        "/api/v1/rights/requests",
        json={"candidate_id": cand["id"], "request_type": "export"},
        headers=ch,
    ).json()
    proc_exp = client.post(
        f"/api/v1/rights/requests/{req_exp['id']}/process",
        json={"status": "completed", "resolution_note": "copy_generated"},
        headers=admin_hdr,
    ).json()
    assert proc_exp["result"]["copy"]["area_text"] == "高新区天府二街"

    # Delete request -> processed & purged
    req_del = client.post(
        "/api/v1/rights/requests",
        json={"candidate_id": cand["id"], "request_type": "delete"},
        headers=ch,
    ).json()
    proc_del = client.post(
        f"/api/v1/rights/requests/{req_del['id']}/process",
        json={"status": "completed", "resolution_note": "deleted_per_dsr"},
        headers=admin_hdr,
    ).json()
    assert proc_del["result"]["deletion_record_id"].startswith("del_")
    assert client.get(f"/api/v1/candidates/{cand['id']}", headers=admin_hdr).json()["anonymized"] is True
