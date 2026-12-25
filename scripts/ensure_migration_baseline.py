#!/usr/bin/env python3
"""Idempotently ensure the production migration baseline is in monthly history."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.build_v3_artifacts import seed_migration_baseline


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--monthly-dir", type=Path, default=Path("cn_ip_monthly"))
    ap.add_argument("--baseline-dir", type=Path, default=Path("migration-baseline/b8f5717b773a"))
    ap.add_argument("--baseline-id", default="migration-b8f5717b773a")
    ap.add_argument("--published-at-utc", default="2026-12-24T07:00:00Z")
    args = ap.parse_args()
    index_path = args.monthly_dir / "cn_ip_monthly_manifest.json"
    if index_path.exists():
        try:
            idx = json.loads(index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            idx = {}
        if any(r.get("release_id") == args.baseline_id for r in idx.get("releases", [])):
            print(f"migration baseline already present: {args.baseline_id}")
            return 0
    if not (args.baseline_dir / "all_cn_cidr_stage.rsc").exists():
        raise SystemExit(f"baseline files missing under {args.baseline_dir}")
    index = seed_migration_baseline(
        cidr_rsc_path=args.baseline_dir / "all_cn_cidr_stage.rsc",
        manifest_path=args.baseline_dir / "cn_ip_manifest.json",
        monthly_dir=args.monthly_dir,
        baseline_id=args.baseline_id,
        published_at_utc=args.published_at_utc,
    )
    print(f"seeded migration baseline {args.baseline_id} into latest {index['release_id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
