from __future__ import annotations

import os
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.config import reset_settings_cache
from app.db.session import init_db
from app.main import create_app
from app.security.audit import reset_anomaly_counter
from app.security.kms import LocalFileKMSProvider, set_kms_provider
from app.security.rbac import Role, create_candidate_session_token, create_staff_jwt


@pytest.fixture()
def env_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test_security.db"
    kms_path = tmp_path / "kms_keys.json"
    db_url = f"sqlite:///{db_path}"

    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("KMS_PROVIDER", "local_file")
    monkeypatch.setenv("KMS_KEY_FILE", str(kms_path))
    monkeypatch.setenv("ANOMALY_VIEW_THRESHOLD", "5")
    monkeypatch.setenv("ANOMALY_EXPORT_THRESHOLD", "2")
    monkeypatch.setenv("JWT_SECRET", "pytest-jwt-secret-key-at-least-32-bytes-long")
    monkeypatch.setenv("SESSION_TOKEN_SECRET", "pytest-session-secret-key-32-bytes")

    reset_settings_cache()
    reset_anomaly_counter()
    set_kms_provider(LocalFileKMSProvider(str(kms_path)))
    engine = init_db(db_url)
    app = create_app()
    client = TestClient(app)

    yield {
        "client": client,
        "db_path": db_path,
        "db_url": db_url,
        "kms_path": kms_path,
        "engine": engine,
    }

    set_kms_provider(None)
    reset_settings_cache()
    reset_anomaly_counter()


def auth_header(
    actor_id: str,
    role: Role,
    city_ids: list[str] | None = None,
    station_ids: list[str] | None = None,
) -> dict[str, str]:
    tok = create_staff_jwt(actor_id=actor_id, role=role, city_ids=city_ids, station_ids=station_ids)
    return {"Authorization": f"Bearer {tok}"}


def cand_header(candidate_id: str, session_id: str = "sess_001") -> dict[str, str]:
    tok = create_candidate_session_token(candidate_id=candidate_id, session_id=session_id)
    return {"X-Session-Token": tok}
