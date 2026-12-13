from __future__ import annotations

from pathlib import Path
from rider_pii_redactor import PIIRedactor
from scripts.eval_redactor import evaluate
from tests.conftest import auth_header
from app.security.rbac import Role


from scripts.generate_pii_dataset import make_id18


def test_ac2_sdk_placeholders_restore_and_boundary_cases():
    redactor = PIIRedactor()
    valid_id = make_id18("110101", "19900101", "123")
    spaced_id = f"{valid_id[:6]} {valid_id[6:14]} {valid_id[14:]}"
    sample = (
        f"你好，我叫欧阳建国，手机号是 138-0013-8000（备用 138-0013-8000），"
        f"身份证号 {spaced_id}，住在北京市朝阳区建国路88号院3号楼2单元501室。"
    )
    res = redactor.redact(sample)
    assert "欧阳建国" not in res.redacted_text
    assert "138-0013-8000" not in res.redacted_text
    assert spaced_id not in res.redacted_text
    assert "北京市朝阳区建国路88号院3号楼2单元501室" not in res.redacted_text
    assert "〔姓名_1〕" in res.redacted_text
    assert res.redacted_text.count("〔手机号_1〕") == 2  # repeated value reuses same placeholder
    assert "〔身份证号_1〕" in res.redacted_text
    assert "〔详细地址_1〕" in res.redacted_text
    # Controlled environment lossless restoration
    assert redactor.restore(res.redacted_text, res.mapping) == sample


def test_ac2_benchmark_240_samples_meets_recall_thresholds():
    root = Path(__file__).resolve().parent.parent
    report = evaluate(root / "datasets" / "pii_benchmark_240.json")
    assert report["total_samples"] >= 200
    assert report["unique_samples"] == report["total_samples"]
    assert report["restore_failures"] == 0
    pe = report["per_entity"]
    assert pe["手机号"]["recall"] == 100.0
    assert pe["身份证号"]["recall"] == 100.0
    assert pe["银行卡号"]["recall"] == 100.0
    assert pe["姓名"]["recall"] >= 95.0
    assert pe["详细地址"]["recall"] >= 95.0
    assert report["hard_negative_fpr_pct"] <= 5.0


def test_ac2_llm_gateway_pre_redacts_before_outbound(env_ctx):
    client = env_ctx["client"]
    hdr = auth_header("rec_1", Role.RECRUITER, city_ids=["city_bj"], station_ids=["st_bj_01"])
    r = client.post(
        "/api/v1/llm/safe-chat",
        json={"text": "我叫李明，电话 139 1234 5678，住海淀区中关村南大街5号甲3栋402"},
        headers=hdr,
    )
    assert r.status_code == 200
    body = r.json()
    assert "李明" not in body["outbound_prompt"]
    assert "139 1234 5678" not in body["outbound_prompt"]
    assert "中关村南大街" not in body["outbound_prompt"]
    assert body["redacted_entity_count"] == 3
