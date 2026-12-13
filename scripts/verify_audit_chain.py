#!/usr/bin/env python3
"""CLI tool to verify SHA-256 hash chain integrity of audit_logs (AC4)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.db.session import init_db, get_session_factory
from app.security.audit import verify_audit_chain


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify audit_logs SHA-256 hash chain.")
    parser.add_argument("--database-url", default=None, help="SQLAlchemy DB URL (defaults to DATABASE_URL env)")
    args = parser.parse_args()

    init_db(args.database_url)
    factory = get_session_factory()
    with factory() as db:
        result = verify_audit_chain(db)

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
