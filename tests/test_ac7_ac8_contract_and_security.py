from __future__ import annotations

import json
from pathlib import Path
from app.services.webhook import sign_webhook_payload, verify_webhook_signature
from scripts.check_licenses import evaluate_license_expression, resolve_runtime_packages


def test_ac8_openapi_contract_v1_and_error_envelope(env_ctx):
    client = env_ctx["client"]

    # Health endpoint
    assert client.get("/health").status_code == 200

    # OpenAPI schema exposes all required Contract v1 paths under /api/v1
    openapi = client.get("/openapi.json").json()
    paths = set(openapi["paths"].keys())
    required_paths = {
        "/api/v1/vault/tokenize",
        "/api/v1/vault/detokenize",
        "/api/v1/vault/keys/rotate",
        "/api/v1/redactor/redact",
        "/api/v1/redactor/restore",
        "/api/v1/llm/safe-chat",
        "/api/v1/candidates",
        "/api/v1/candidates/{candidate_id}",
        "/api/v1/approvals",
        "/api/v1/audit/logs",
        "/api/v1/audit/verify",
        "/api/v1/audit/alerts",
        "/api/v1/retention/run",
        "/api/v1/consents",
        "/api/v1/rights/withdraw-consent",
        "/api/v1/rights/requests",
    }
    assert required_paths.issubset(paths)

    # Error envelope strictly matches Contract v1: {code, message}
    unauth = client.post("/api/v1/vault/tokenize", json={"type": "phone", "value": "13800138000"})
    assert unauth.status_code == 401
    err = unauth.json()
    assert set(err.keys()) == {"code", "message"}

    # Exported docs/openapi.json matches live OpenAPI paths
    doc_path = Path(__file__).resolve().parent.parent / "docs" / "openapi.json"
    assert doc_path.exists()
    exported = json.loads(doc_path.read_text(encoding="utf-8"))
    assert required_paths.issubset(set(exported["paths"].keys()))


def test_webhook_hmac_sha256_contract_v1():
    body, sig = sign_webhook_payload("candidate.created", {"candidate_id": "cand-1"}, secret="test-hmac-secret")
    assert sig.startswith("sha256=")
    assert verify_webhook_signature(body, sig, secret="test-hmac-secret") is True
    assert verify_webhook_signature(body + " ", sig, secret="test-hmac-secret") is False


def test_license_expression_evaluator_handles_compound_and_or_unknown():
    # Allowed atomic & dual OR expressions
    assert evaluate_license_expression("MIT")[0] is True
    assert evaluate_license_expression("Apache-2.0 OR BSD-3-Clause")[0] is True
    assert evaluate_license_expression("MIT AND BSD-3-Clause")[0] is True
    # Mixed AND containing forbidden or non-allowlisted license MUST FAIL
    assert evaluate_license_expression("MIT AND MPL-2.0")[0] is False
    assert evaluate_license_expression("MIT AND GPL-3.0")[0] is False
    assert evaluate_license_expression("Apache-2.0 AND LGPL-3.0")[0] is False
    # UNKNOWN / empty MUST FAIL
    assert evaluate_license_expression("UNKNOWN")[0] is False
    assert evaluate_license_expression("")[0] is False
    # Runtime dependency graph must NOT pull in certifi (MPL-2.0) or httpx
    runtime = resolve_runtime_packages()
    assert "certifi" not in runtime
    assert "pg8000" in runtime
