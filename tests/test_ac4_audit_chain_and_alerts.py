from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

from tests.conftest import auth_header
from app.security.rbac import Role


def test_ac4_audit_hash_chain_tamper_detection_and_anomaly_alerts(env_ctx):
    client = env_ctx["client"]
    db_path = env_ctx["db_path"]
    db_url = env_ctx["db_url"]
    admin_hdr = auth_header("admin_1", Role.ADMIN)
    auditor_hdr = auth_header("aud_1", Role.AUDITOR)

    # Generate 5+ audit events and trigger BULK_VIEW_ANOMALY (threshold=5 in fixture)
    tok = client.post(
        "/api/v1/vault/tokenize",
        json={"type": "phone", "value": "13611112222", "city_id": "city_bj", "station_id": "st_bj_01"},
        headers=admin_hdr,
    ).json()["token"]

    for idx in range(5):
        r = client.post(
            "/api/v1/vault/detokenize",
            json={"token": tok, "reason": f"batch_check_{idx}"},
            headers=admin_hdr,
        )
        assert r.status_code == 200

    # Verify anomaly alert was raised
    alerts = client.get("/api/v1/audit/alerts", headers=auditor_hdr).json()["items"]
    assert any(a["alert_type"] == "BULK_VIEW_ANOMALY" and a["actor_id"] == "admin_1" for a in alerts)

    # Verify intact chain via API and CLI script
    v_ok = client.get("/api/v1/audit/verify", headers=auditor_hdr).json()
    assert v_ok["valid"] is True
    assert v_ok["checked_rows"] >= 6

    root = Path(__file__).resolve().parent.parent
    cli_ok = subprocess.run(
        [sys.executable, str(root / "scripts" / "verify_audit_chain.py"), "--database-url", db_url],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_ok.returncode == 0
    assert json.loads(cli_ok.stdout)["valid"] is True

    # Tamper with row seq=3 directly in SQLite
    conn = sqlite3.connect(str(db_path))
    target_event_id = conn.execute("SELECT event_id FROM audit_logs WHERE seq = 3").fetchone()[0]
    conn.execute("UPDATE audit_logs SET reason = 'TAMPERED_REASON' WHERE seq = 3")
    conn.commit()
    conn.close()

    # API verifier MUST detect tamper and pinpoint seq == 3
    v_bad = client.get("/api/v1/audit/verify", headers=auditor_hdr).json()
    assert v_bad["valid"] is False
    assert any(f["seq"] == 3 and f["event_id"] == target_event_id and f["issue"] == "record_hash_tampered" for f in v_bad["findings"])

    # CLI verifier MUST exit non-zero (2) and pinpoint seq == 3
    cli_bad = subprocess.run(
        [sys.executable, str(root / "scripts" / "verify_audit_chain.py"), "--database-url", db_url],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_bad.returncode == 2
    parsed_bad = json.loads(cli_bad.stdout)
    assert parsed_bad["valid"] is False
    assert any(f["seq"] == 3 and f["event_id"] == target_event_id for f in parsed_bad["findings"])
