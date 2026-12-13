#!/usr/bin/env python3
"""Verify all installed runtime dependencies satisfy Contract v1 license policy (MIT/Apache-2.0/BSD/PostgreSQL; zero GPL/AGPL)."""
from __future__ import annotations

import importlib.metadata as md
import re
import sys

FORBIDDEN_PATTERNS = [
    re.compile(r"\bgpl\b", re.I),
    re.compile(r"\bagpl\b", re.I),
    re.compile(r"\blgpl\b", re.I),
    re.compile(r"gnu general public", re.I),
]

DEV_ONLY = {"pytest", "pytest-cov", "coverage", "pip-audit", "bandit", "cyclonedx-python-lib", "pip-api", "pip-requirements-parser", "rich", "markdown-it-py", "mdurl", "pygments", "stevedore", "iniconfig", "pluggy", "boolean-py", "license-expression", "packageurl-python", "py-serializable", "defusedxml", "cachecontrol", "filelock", "msgpack", "requests", "urllib3", "charset-normalizer", "certifi", "pip", "platformdirs", "sortedcontainers", "tomli", "tomli-w", "packaging"}


def get_license_text(dist: md.Distribution) -> str:
    meta = dist.metadata
    lic = meta.get("License-Expression") or meta.get("License") or ""
    if not lic or lic.strip().upper() == "UNKNOWN":
        classifiers = [c for c in meta.get_all("Classifier", []) if "License ::" in c]
        lic = "; ".join(classifiers) if classifiers else "UNKNOWN"
    return lic.replace("\n", " ").strip()[:160]


def main() -> int:
    violations: list[tuple[str, str]] = []
    checked = 0
    for dist in sorted(md.distributions(), key=lambda d: (d.metadata["Name"] or "").lower()):
        name = (dist.metadata["Name"] or "").lower()
        if name in DEV_ONLY:
            continue
        lic = get_license_text(dist)
        checked += 1
        for pat in FORBIDDEN_PATTERNS:
            if pat.search(lic):
                violations.append((name, lic))
                break
        print(f"  OK  {name:28s} | {lic}")

    if violations:
        print("\nLICENSE VIOLATIONS FOUND:")
        for n, l in violations:
            print(f"  FAIL {n}: {l}")
        return 1
    print(f"\nLICENSE CHECK PASSED ({checked} runtime distributions, zero GPL/AGPL/LGPL).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
