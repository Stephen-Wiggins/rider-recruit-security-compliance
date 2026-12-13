#!/usr/bin/env python3
"""
Strictly verify EVERY installed runtime dependency against Contract v1 license policy:
  - Allowed: MIT / MIT-0 / Apache-2.0 / BSD / PostgreSQL / PSF-2.0 / ISC
  - Forbidden: GPL / AGPL / LGPL / UNKNOWN / unverified license text
  - Zero truncation on full license metadata check; exports complete version + license table to artifacts/runtime-licenses.md
"""
from __future__ import annotations

import importlib.metadata as md
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_PATTERNS = [
    re.compile(r"\bgpl\b", re.I),
    re.compile(r"\bagpl\b", re.I),
    re.compile(r"\blgpl\b", re.I),
    re.compile(r"gnu general public", re.I),
    re.compile(r"affero", re.I),
]

ALLOWED_PATTERNS = [
    re.compile(r"\bmit\b", re.I),
    re.compile(r"mit-0", re.I),
    re.compile(r"apache", re.I),
    re.compile(r"\bbsd\b", re.I),
    re.compile(r"postgresql", re.I),
    re.compile(r"psf-?2\.0|python software foundation", re.I),
    re.compile(r"\bisc\b", re.I),
]

DEV_ONLY = {
    "pytest", "pytest-cov", "coverage", "pip-audit", "pip_audit", "bandit",
    "cyclonedx-python-lib", "pip-api", "pip_api", "pip-requirements-parser",
    "rich", "markdown-it-py", "mdurl", "pygments", "stevedore", "iniconfig",
    "pluggy", "boolean-py", "boolean.py", "license-expression", "packageurl-python",
    "py-serializable", "defusedxml", "cachecontrol", "filelock", "msgpack",
    "requests", "urllib3", "charset-normalizer", "certifi", "pip", "platformdirs",
    "sortedcontainers", "tomli", "tomli-w", "tomli_w", "packaging", "pyparsing",
}


def extract_full_license(dist: md.Distribution) -> tuple[str, str]:
    """Return (short_label, full_untruncated_metadata) for strict checking."""
    meta = dist.metadata
    expr = (meta.get("License-Expression") or "").strip()
    lic_field = (meta.get("License") or "").strip()
    classifiers = [c.split("::")[-1].strip() for c in meta.get_all("Classifier", []) if "License ::" in c]

    full_parts = [p for p in [expr, lic_field, "; ".join(classifiers)] if p and p.upper() != "UNKNOWN"]
    full_text = " | ".join(full_parts)

    if expr:
        short = expr
    elif classifiers:
        short = "; ".join(classifiers)
    elif lic_field and lic_field.upper() != "UNKNOWN":
        short = lic_field.splitlines()[0].strip()[:80]
    else:
        short = "UNKNOWN"
    return short, full_text


def main() -> int:
    violations: list[tuple[str, str, str]] = []
    rows: list[tuple[str, str, str]] = []

    for dist in sorted(md.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = (dist.metadata["Name"] or "").lower()
        version = dist.version
        if name in DEV_ONLY:
            continue
        short, full_text = extract_full_license(dist)
        rows.append((name, version, short))

        if not full_text or short == "UNKNOWN":
            violations.append((name, version, "UNKNOWN or missing license metadata"))
            continue
        if any(pat.search(full_text) for pat in FORBIDDEN_PATTERNS):
            violations.append((name, version, f"Forbidden license matched: {short}"))
            continue
        if not any(pat.search(full_text) for pat in ALLOWED_PATTERNS):
            violations.append((name, version, f"Not in allowlist (MIT/Apache/BSD/PG/PSF): {short}"))
            continue
        print(f"  OK  {name:34s} {version:10s} | {short}")

    out_md = ROOT / "artifacts" / "runtime-licenses.md"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# 运行时依赖完整版本与开源许可证清单",
        "",
        f"经 `scripts/check_licenses.py` 逐包全文扫描（无截断、禁止 UNKNOWN、禁止 GPL/AGPL/LGPL），共核验 `{len(rows)}` 个运行时包：",
        "",
        "| Package | Version | License |",
        "| :--- | :--- | :--- |",
    ]
    for n, v, s in rows:
        lines.append(f"| `{n}` | `{v}` | {s} |")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")

    if violations:
        print("\nLICENSE VIOLATIONS FOUND:")
        for n, v, reason in violations:
            print(f"  FAIL {n}=={v}: {reason}")
        return 1

    print(f"\nLICENSE CHECK PASSED ({len(rows)} runtime packages, zero UNKNOWN, zero GPL/AGPL/LGPL; inventory -> {out_md}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
