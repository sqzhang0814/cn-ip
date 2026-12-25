#!/usr/bin/env python3
"""Cross-version consistency verification for v3 mixed shards and monthly index."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.build_v3_artifacts import (
    _delta_between,
    _load_release,
    canonical_records_sha512,
    records_coverage,
    routeros_set_digest_sha512,
)


def verify_latest(root: Path) -> None:
    manifest_path = root / "cn_ip_mixed_manifest.json"
    if not manifest_path.exists():
        raise SystemExit("cn_ip_mixed_manifest.json missing")
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    if m.get("schema_version") != 1 or m.get("representation") != "mixed":
        raise SystemExit("unexpected mixed manifest schema")
    counts = m["counts"]
    if not (counts["original_cidr_count"] >= 3500 and counts["original_cidr_count"] <= 6000):
        raise SystemExit("original CIDR count gate failed")
    total = counts["record_count"]
    if total != counts["minimal_interval_count"]:
        raise SystemExit("mixed interval count mismatch")
    if counts["mixed_cidr_records"] + counts["mixed_range_records"] + counts["mixed_single_records"] != total:
        raise SystemExit("mixed type counts mismatch")
    parts = m["artifacts"]["mixed_json_shards"]
    entries = []
    for fm in parts["files"]:
        p = root / fm["path"]
        raw = p.read_bytes()
        if len(raw) != fm["bytes"] or hashlib.sha512(raw).hexdigest() != fm["sha512"]:
            raise SystemExit(f"mixed shard hash/size mismatch: {p}")
        obj = json.loads(raw)
        if obj["generation_id"] != m["generation_id"] or obj["part"] != fm["part"]:
            raise SystemExit(f"mixed shard version mismatch: {p}")
        entries.extend(obj["entries"])
    if len(entries) != total:
        raise SystemExit("mixed shard entries total mismatch")
    if canonical_records_sha512(entries) != m["hashes"]["mixed_records_sha512"]:
        raise SystemExit("mixed shards canonical hash mismatch")
    if routeros_set_digest_sha512(entries) != m["hashes"]["mixed_set_digest_sha512"]:
        raise SystemExit("mixed shards set digest mismatch")
    if records_coverage(entries) != counts["ipv4_address_coverage"]:
        raise SystemExit("mixed shards coverage mismatch")


def verify_monthly(monthly: Path) -> None:
    index_path = monthly / "cn_ip_monthly_manifest.json"
    comp_path = monthly / "cn_ip_monthly_manifest.sha512"
    raw_index = index_path.read_bytes()
    comp = comp_path.read_text(encoding="ascii").strip().split()
    if len(comp) != 2 or comp[0] != hashlib.sha512(raw_index).hexdigest() or int(comp[1]) != len(raw_index):
        raise SystemExit("monthly index companion checksum/size mismatch")
    idx = json.loads(raw_index)
    if idx.get("schema_version") != 1 or idx.get("representation") != "mixed":
        raise SystemExit("monthly index schema mismatch")
    if idx["release_id"] != idx["latest"]["release_id"] or idx["generation_id"] != idx["latest"]["generation_id"]:
        raise SystemExit("monthly latest/index version mismatch")
    releases = idx["releases"]
    if len(releases) > idx["retention"]["max_previous_releases"] + 1:
        raise SystemExit("retention limit exceeded")
    snaps = {}
    for meta in releases:
        rid = meta["release_id"]
        path = monthly / meta["snapshot_path"]
        snap = _load_release(path)
        if snap["generation_id"] != meta["generation_id"] or snap["counts"]["record_count"] != meta["record_count"]:
            raise SystemExit(f"release meta mismatch {path}")
        if snap["counts"]["ipv4_address_coverage"] != meta["ipv4_address_coverage"]:
            raise SystemExit(f"release coverage mismatch {path}")
        if canonical_records_sha512(snap["records"]) != meta["records_sha512"]:
            raise SystemExit(f"release records hash mismatch {path}")
        snap_digest = snap.get("set_digest_sha512") or snap.get("hashes", {}).get("set_digest_sha512")
        if routeros_set_digest_sha512(snap["records"]) != meta["set_digest_sha512"] or snap_digest != meta["set_digest_sha512"]:
            raise SystemExit(f"release set digest mismatch {path}")
        snaps[rid] = snap
    latest = idx["latest"]["release_id"]
    target = snaps[latest]
    expected_from = [r["release_id"] for r in releases if r["release_id"] != latest]
    actual_from = [d["from_release"] for d in idx["deltas"]]
    if sorted(actual_from) != sorted(expected_from):
        raise SystemExit("deltas do not cover exactly all retained prior releases")
    for dm in idx["deltas"]:
        if dm["to_release"] != latest or dm["to_generation"] != target["generation_id"]:
            raise SystemExit("delta target/version mismatch")
        p = monthly / dm["path"]
        raw = p.read_bytes()
        if len(raw) != dm["bytes"] or hashlib.sha512(raw).hexdigest() != dm["sha512"]:
            raise SystemExit(f"delta hash/size mismatch: {p}")
        d = json.loads(raw)
        old = snaps[dm["from_release"]]
        if d["to_generation"] != target["generation_id"] or d["from_generation"] != old["generation_id"]:
            raise SystemExit(f"delta payload version mismatch: {p}")
        if d["to_records_sha512"] != target["records_sha512"] or d["from_records_sha512"] != old["records_sha512"]:
            raise SystemExit(f"delta payload record hashes mismatch: {p}")
        exp = _delta_between(old["records"], target["records"])
        if d["added"] != exp["added"] or d["removed"] != exp["removed"]:
            raise SystemExit(f"delta records differ from recomputed direct diff: {p}")
        if d["added_ipv4_addresses"] != exp["added_ipv4_addresses"] or d["removed_ipv4_addresses"] != exp["removed_ipv4_addresses"]:
            raise SystemExit(f"delta coverage differs from recomputed direct diff: {p}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--latest-root", type=Path)
    ap.add_argument("--monthly-dir", type=Path)
    args = ap.parse_args()
    if args.latest_root:
        verify_latest(args.latest_root)
        print("latest mixed artifacts verified")
    if args.monthly_dir:
        verify_monthly(args.monthly_dir)
        print("monthly release index/artifacts verified")
    if not args.latest_root and not args.monthly_dir:
        raise SystemExit("specify --latest-root and/or --monthly-dir")


if __name__ == "__main__":
    main()
