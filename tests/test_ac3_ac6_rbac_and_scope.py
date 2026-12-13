from __future__ import annotations

from tests.conftest import auth_header
from app.security.rbac import Role


def _seed_candidate(client, city_id="city_bj", station_id="st_bj_01"):
    admin_hdr = auth_header("admin_seed", Role.ADMIN)
    r = client.post(
        "/api/v1/candidates",
        json={
            "name": "赵敏",
            "phone": "13700001111",
            "birth_ym": "1995-06",
            "area_text": "朝阳区望京街道",
            "job_type": "fulltime",
            "has_ebike": True,
            "source_channel": "qr_poster",
            "city_id": city_id,
            "station_id": station_id,
            "consent_version": "v1.0",
        },
        headers=admin_hdr,
    )
    assert r.status_code == 200
    return r.json()


def test_ac3_detokenize_denied_without_permission_or_reason_and_both_audited(env_ctx):
    client = env_ctx["client"]
    cand = _seed_candidate(client)
    phone_tok = cand["phone_token"]
    admin_hdr = auth_header("admin_1", Role.ADMIN)
    auditor_hdr = auth_header("aud_1", Role.AUDITOR, city_ids=["city_bj"], station_ids=["st_bj_01"])
    rec_hdr = auth_header("rec_1", Role.RECRUITER, city_ids=["city_bj"], station_ids=["st_bj_01"])

    # Case A: Missing/blank reason (even by admin) -> 422 REASON_REQUIRED + audit log
    r_no_reason = client.post(
        "/api/v1/vault/detokenize",
        json={"token": phone_tok, "reason": "   "},
        headers=admin_hdr,
    )
    assert r_no_reason.status_code == 422
    assert r_no_reason.json()["code"] == "REASON_REQUIRED"

    # Case B: Auditor attempts detokenize -> 403 FORBIDDEN_ROLE + audit log
    r_auditor = client.post(
        "/api/v1/vault/detokenize",
        json={"token": phone_tok, "reason": "compliance_check"},
        headers=auditor_hdr,
    )
    assert r_auditor.status_code == 403
    assert r_auditor.json()["code"] == "FORBIDDEN_ROLE"

    # Case C: Recruiter in-scope WITHOUT approval ticket -> 403 APPROVAL_REQUIRED + audit log
    r_unapproved = client.post(
        "/api/v1/vault/detokenize",
        json={"token": phone_tok, "reason": "call_candidate"},
        headers=rec_hdr,
    )
    assert r_unapproved.status_code == 403
    assert r_unapproved.json()["code"] == "APPROVAL_REQUIRED"

    # Verify all 3 denials were recorded in audit_logs with outcome == 'denied'
    logs = client.get("/api/v1/audit/logs?action=vault.detokenize", headers=auditor_hdr).json()["items"]
    denied_actors = [(x["actor_id"], x["outcome"]) for x in logs if x["outcome"] == "denied"]
    assert ("admin_1", "denied") in denied_actors
    assert ("aud_1", "denied") in denied_actors
    assert ("rec_1", "denied") in denied_actors

    # Case D: Recruiter gets approval ticket -> detokenize succeeds
    apr = client.post(
        "/api/v1/approvals",
        json={
            "purpose": "detokenize",
            "target_resource_id": phone_tok,
            "city_id": "city_bj",
            "station_id": "st_bj_01",
            "reason": "schedule_onsite_interview",
        },
        headers=rec_hdr,
    ).json()
    ops_hdr = auth_header("ops_bj", Role.OPS, city_ids=["city_bj"])
    dec = client.post(
        f"/api/v1/approvals/{apr['id']}/decision",
        json={"decision": "approved", "valid_hours": 12},
        headers=ops_hdr,
    )
    assert dec.status_code == 200

    r_ok = client.post(
        "/api/v1/vault/detokenize",
        json={"token": phone_tok, "reason": "schedule_onsite_interview", "approval_id": apr["id"]},
        headers=rec_hdr,
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["value"] == "13700001111"


def test_ac6_cross_city_and_cross_station_isolation_for_every_role(env_ctx):
    client = env_ctx["client"]
    cand_bj = _seed_candidate(client, city_id="city_bj", station_id="st_bj_01")
    cand_sh = _seed_candidate(client, city_id="city_sh", station_id="st_sh_01")

    # 1. Recruiter (city_bj, st_bj_01): allowed own station, denied other station in same city & other city
    rec_hdr = auth_header("rec_bj1", Role.RECRUITER, city_ids=["city_bj"], station_ids=["st_bj_01"])
    assert client.get(f"/api/v1/candidates/{cand_bj['id']}", headers=rec_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_sh['id']}", headers=rec_hdr).status_code == 403
    cand_bj2 = _seed_candidate(client, city_id="city_bj", station_id="st_bj_02")
    assert client.get(f"/api/v1/candidates/{cand_bj2['id']}", headers=rec_hdr).status_code == 403

    # 2. Station Manager (city_bj, st_bj_01): allowed own station, denied st_bj_02 & city_sh
    sm_hdr = auth_header("sm_bj1", Role.STATION_MANAGER, city_ids=["city_bj"], station_ids=["st_bj_01"])
    assert client.get(f"/api/v1/candidates/{cand_bj['id']}", headers=sm_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_bj2['id']}", headers=sm_hdr).status_code == 403
    assert client.get(f"/api/v1/candidates/{cand_sh['id']}", headers=sm_hdr).status_code == 403

    # 3. Ops (city_bj): allowed all stations in city_bj, denied city_sh
    ops_hdr = auth_header("ops_bj", Role.OPS, city_ids=["city_bj"])
    assert client.get(f"/api/v1/candidates/{cand_bj['id']}", headers=ops_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_bj2['id']}", headers=ops_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_sh['id']}", headers=ops_hdr).status_code == 403

    # 4. Auditor (scoped to city_bj): allowed masked view in city_bj, denied city_sh, always denied write/detokenize
    aud_hdr = auth_header("aud_bj", Role.AUDITOR, city_ids=["city_bj"])
    assert client.get(f"/api/v1/candidates/{cand_bj['id']}", headers=aud_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_sh['id']}", headers=aud_hdr).status_code == 403
    assert client.post(
        "/api/v1/vault/detokenize",
        json={"token": cand_bj["phone_token"], "reason": "audit"},
        headers=aud_hdr,
    ).status_code == 403

    # 5. Admin: global visibility across cities & stations
    admin_hdr = auth_header("admin_global", Role.ADMIN)
    assert client.get(f"/api/v1/candidates/{cand_bj['id']}", headers=admin_hdr).status_code == 200
    assert client.get(f"/api/v1/candidates/{cand_sh['id']}", headers=admin_hdr).status_code == 200
