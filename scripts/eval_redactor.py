#!/usr/bin/env python3
"""Evaluate PIIRedactor against datasets/pii_benchmark_240.json and verify AC2 thresholds."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rider_pii_redactor import PIIRedactor


def evaluate(dataset_path: Path, report_path: Path | None = None) -> dict:
    samples = json.loads(dataset_path.read_text(encoding="utf-8"))
    redactor = PIIRedactor()

    stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    neg_total = 0
    neg_fp_samples = 0
    misses: list[dict] = []
    false_positives: list[dict] = []
    restore_failures = 0

    for item in samples:
        res = redactor.redact(item["text"])
        if redactor.restore(res.redacted_text, res.mapping) != item["text"]:
            restore_failures += 1

        exp_pairs = [(e["type"], e["value"]) for e in item["expected"]]
        pred_pairs = [(e.entity_type, e.value) for e in res.entities]

        if not exp_pairs:
            neg_total += 1
            if pred_pairs:
                neg_fp_samples += 1

        remaining_pred = list(pred_pairs)
        for etype, eval_val in exp_pairs:
            if (etype, eval_val) in remaining_pred:
                stats[etype]["tp"] += 1
                remaining_pred.remove((etype, eval_val))
            else:
                stats[etype]["fn"] += 1
                misses.append({"id": item["id"], "type": etype, "expected": eval_val, "pred": pred_pairs})

        for ptype, pval in remaining_pred:
            stats[ptype]["fp"] += 1
            false_positives.append({"id": item["id"], "type": ptype, "value": pval, "text": item["text"]})

    summary: dict[str, dict[str, float | int]] = {}
    for etype in ["手机号", "身份证号", "银行卡号", "姓名", "详细地址"]:
        s = stats[etype]
        tp, fp, fn = s["tp"], s["fp"], s["fn"]
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0
        summary[etype] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "recall": round(recall * 100, 2),
            "precision": round(precision * 100, 2),
            "f1": round(f1 * 100, 2),
        }

    total_fp = sum(s["fp"] for s in stats.values())
    total_pred = sum(s["tp"] + s["fp"] for s in stats.values())
    neg_fpr = round((neg_fp_samples / neg_total) * 100, 2) if neg_total else 0.0
    overall_fpr = round((total_fp / total_pred) * 100, 2) if total_pred else 0.0

    report = {
        "total_samples": len(samples),
        "unique_samples": len({item["text"] for item in samples}),
        "hard_negative_samples": neg_total,
        "restore_failures": restore_failures,
        "per_entity": summary,
        "hard_negative_fpr_pct": neg_fpr,
        "overall_fp_rate_pct": overall_fpr,
        "misses_count": len(misses),
        "false_positives_count": len(false_positives),
    }

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# PII 脱敏工具 240 条合成样本评测报告（AC2）",
            "",
            f"- 样本总数：`{len(samples)}` 条（含 `{neg_total}` 条零 PII 负样本，覆盖空格/连字符手机号、+86/全角数字、带空格身份证、外文姓名、复姓、混写地址、银行卡等边界）",
            f"- 占位符格式：`〔类型_序号〕`，受控环境无损回填失败数：`{restore_failures}`",
            f"- 负样本误报率（Hard-Negative FPR）：`{neg_fpr}%`（`{neg_fp_samples}/{neg_total}`）",
            f"- 全局预测误报占比（FP / (TP + FP)）：`{overall_fpr}%`（`{total_fp}/{total_pred}`）",
            "",
            "| 实体类型 | TP | FP | FN | Recall (%) | Precision (%) | F1 (%) | 验收门槛 |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
        ]
        thresholds = {
            "手机号": "100%",
            "身份证号": "100%",
            "银行卡号": "100%",
            "姓名": "≥95%",
            "详细地址": "≥95%",
        }
        for etype, m in summary.items():
            lines.append(
                f"| {etype} | {m['tp']} | {m['fp']} | {m['fn']} | **{m['recall']:.2f}%** | {m['precision']:.2f}% | {m['f1']:.2f}% | {thresholds[etype]} |"
            )
        report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return report


def main() -> None:
    ds = ROOT / "datasets" / "pii_benchmark_240.json"
    rp = ROOT / "artifacts" / "redactor-benchmark-report.md"
    rep = evaluate(ds, rp)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    pe = rep["per_entity"]
    assert rep["total_samples"] >= 200, "Need >=200 samples"
    assert rep["unique_samples"] == rep["total_samples"], "Samples must be unique"
    assert rep["restore_failures"] == 0, "Restore failed"
    assert pe["手机号"]["recall"] == 100.0, f"Phone recall {pe['手机号']['recall']} != 100%"
    assert pe["身份证号"]["recall"] == 100.0, f"ID recall {pe['身份证号']['recall']} != 100%"
    assert pe["银行卡号"]["recall"] == 100.0, f"Bank card recall {pe['银行卡号']['recall']} != 100%"
    assert pe["姓名"]["recall"] >= 95.0, f"Name recall {pe['姓名']['recall']} < 95%"
    assert pe["详细地址"]["recall"] >= 95.0, f"Address recall {pe['详细地址']['recall']} < 95%"
    print("AC2 BENCHMARK PASSED!")


if __name__ == "__main__":
    main()
