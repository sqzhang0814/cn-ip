#!/usr/bin/env python3
"""Build v3 data-only artifacts on top of the validated CIDR generator.

Reads the already-validated all_cn_cidr_stage.rsc + manifest v2, computes a
lossless CIDR/Range mixed representation, emits data-only mixed shards and a
manual/audit mixed RSC, and optionally publishes an immutable monthly release
index with direct net deltas from recent monthly releases.

No RouterOS commands from this module are downloaded or executed by RouterOS.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.build_cn_ip import (
    MAX_ROUTEROS_USER_OUTPUT_BYTES,
    ValidationError,
    _atomic_write,
    canonical_sha256,
    routeros_json_dumps,
)


SCHEMA_MIXED = 1
SCHEMA_MONTHLY = 1
SCHEMA_DELTA = 1
LIST_MIXED_RSC = "CN_IP_V3_STAGE"
DEFAULT_RETAIN_PREVIOUS = 6


# ---------------------------------------------------------------------------
# Lossless CIDR -> mixed CIDR/Range records
# ---------------------------------------------------------------------------


def parse_cidr_rsc(path: Path) -> list[ipaddress.IPv4Network]:
    """Read the canonical CIDRs emitted by the existing builder and validate them."""
    text = path.read_text(encoding="utf-8")
    nets: list[ipaddress.IPv4Network] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.startswith("/ip firewall address-list add "):
            continue
        m = re.search(r"(?:^| )address=(\S+)", line)
        if not m:
            raise ValidationError(f"{path}:{line_no}: address= missing")
        try:
            net = ipaddress.IPv4Network(m.group(1), strict=True)
        except ValueError as exc:
            raise ValidationError(f"{path}:{line_no}: invalid CIDR {m.group(1)!r}") from exc
        nets.append(net)
    nets = sorted(set(nets), key=lambda n: (int(n.network_address), n.prefixlen))
    if not nets:
        raise ValidationError(f"{path}: no CIDR entries found")
    previous_end = -1
    for net in nets:
        if int(net.network_address) <= previous_end:
            raise ValidationError(f"{path}: overlapping/duplicate CIDRs are not allowed")
        previous_end = int(net.broadcast_address)
    return nets


def merge_intervals(networks: Iterable[ipaddress.IPv4Network]) -> list[tuple[int, int]]:
    raw = sorted((int(n.network_address), int(n.broadcast_address)) for n in networks)
    merged: list[list[int]] = []
    for start, end in raw:
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1][1] = end
        else:
            merged.append([start, end])
    return [(a, b) for a, b in merged]


def _is_single_prefix(start: int, end: int) -> bool:
    size = end - start + 1
    return size > 0 and (size & (size - 1)) == 0 and start % size == 0


def _interval_to_cidr(start: int, end: int) -> str:
    prefix = 32 - ((end - start + 1).bit_length() - 1)
    return str(ipaddress.IPv4Network((start, prefix)))


def _interval_to_host(start: int, end: int) -> str:
    return str(ipaddress.IPv4Address(start))


def _interval_to_range(start: int, end: int) -> str:
    left = str(ipaddress.IPv4Address(start))
    if start == end:
        return left
    return left + "-" + str(ipaddress.IPv4Address(end))


def record_bounds(record: str) -> tuple[int, int]:
    """Return inclusive integer bounds and require a full, canonical RouterOS IPv4 record."""
    if not isinstance(record, str) or not record or len(record) > 35:
        raise ValidationError(f"invalid record: {record!r}")
    if "-" in record:
        parts = record.split("-")
        if len(parts) != 2:
            raise ValidationError(f"invalid range: {record!r}")
        try:
            left = ipaddress.IPv4Address(parts[0])
            right = ipaddress.IPv4Address(parts[1])
        except ValueError as exc:
            raise ValidationError(f"invalid range: {record!r}") from exc
        if str(left) != parts[0] or str(right) != parts[1] or int(left) > int(right):
            raise ValidationError(f"non-canonical or reversed range: {record!r}")
        if _is_single_prefix(int(left), int(right)):
            raise ValidationError(f"range that is a single prefix must be CIDR: {record!r}")
        return int(left), int(right)
    if "/" in record:
        try:
            net = ipaddress.IPv4Network(record, strict=True)
        except ValueError as exc:
            raise ValidationError(f"invalid CIDR: {record!r}") from exc
        if str(net) != record:
            raise ValidationError(f"non-canonical CIDR: {record!r}")
        return int(net.network_address), int(net.broadcast_address)
    try:
        addr = ipaddress.IPv4Address(record)
    except ValueError as exc:
        raise ValidationError(f"invalid single address: {record!r}") from exc
    if str(addr) != record:
        raise ValidationError(f"non-canonical address: {record!r}")
    return int(addr), int(addr)


def record_sort_key(record: str) -> tuple[int, int]:
    a, b = record_bounds(record)
    return a, b


def build_mixed_representation(networks: Sequence[ipaddress.IPv4Network]) -> dict:
    """Return mixed records and metadata; proves coverage/equivalence exactly."""
    if not networks:
        raise ValidationError("empty network set")
    nets = sorted(set(networks), key=lambda n: (int(n.network_address), n.prefixlen))
    if len(nets) != len(networks):
        raise ValidationError("duplicate CIDR in source")
    previous_end = -1
    for n in nets:
        if int(n.network_address) <= previous_end:
            raise ValidationError("overlapping CIDRs in source")
        previous_end = int(n.broadcast_address)
    intervals = merge_intervals(nets)
    records: list[str] = []
    for start, end in intervals:
        if start == end:
            # RouterOS stores an added host prefix (/32) as a bare IPv4 address.
            records.append(_interval_to_host(start, end))
        elif _is_single_prefix(start, end):
            records.append(_interval_to_cidr(start, end))
        else:
            records.append(_interval_to_range(start, end))
    # Validate every generated record and prove exact interval equality both ways.
    generated_intervals = [record_bounds(r) for r in records]
    for i in range(len(generated_intervals) - 1):
        if generated_intervals[i][1] + 1 >= generated_intervals[i + 1][0]:
            raise ValidationError("generated records are not strictly disjoint and non-adjacent")
    original_intervals = merge_intervals(nets)
    if generated_intervals != original_intervals:
        raise ValidationError("mixed representation is not interval-equivalent to the CIDR set")
    original_coverage = sum(n.num_addresses for n in nets)
    generated_coverage = sum(b - a + 1 for a, b in generated_intervals)
    if original_coverage != generated_coverage:
        raise ValidationError("mixed representation coverage mismatch")
    minimal_cidr = list(ipaddress.collapse_addresses(nets))
    return {
        "records": records,
        "original_cidr_count": len(nets),
        "minimal_cidr_count": len(minimal_cidr),
        "minimal_interval_count": len(intervals),
        "mixed_record_count": len(records),
        "mixed_cidr_records": sum(1 for r in records if "/" in r),
        "mixed_range_records": sum(1 for r in records if "-" in r),
        "mixed_single_records": sum(1 for r in records if "/" not in r and "-" not in r),
        "coverage": original_coverage,
        "records_sha512": canonical_records_sha512(records),
    }


def canonical_records_sha512(records: Sequence[str]) -> str:
    """SHA-512 of newline-joined records sorted by ascending IPv4 start/end.

    Mixed records are disjoint so starts are unique. RouterOS can reproduce
    this with ``print as-value order-by=address`` and a trailing-newline loop.
    """
    ordered = sorted(records, key=record_sort_key)
    if len(set(ordered)) != len(ordered):
        raise ValidationError("duplicate record cannot be hashed as canonical set")
    payload = ("\n".join(ordered) + "\n").encode("utf-8")
    return hashlib.sha512(payload).hexdigest()


def canonical_cidr_records_sha512(networks: Sequence[ipaddress.IPv4Network]) -> str:
    records = [str(n) for n in sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))]
    return canonical_records_sha512(records)


SET_DIGEST_ALGORITHM = "sha512-4x48-sum-mod-2^48"
SET_DIGEST_MOD = 1 << 48


def routeros_set_digest_sha512(records: Sequence[str]) -> dict:
    """Order-independent full-set digest reproducible by native RouterOS.

    RouterOS 7.25.3 ``order-by=address`` is not a single canonical global order
    for a mix of CIDR and range records (ranges sort differently). Each normalized
    record is therefore SHA-512 hashed individually and four 48-bit chunks are
    summed modulo 2^48. The limbs fit exactly in RouterOS numeric/JSON-safe range.
    """
    limbs = [0, 0, 0, 0]
    for rec in records:
        record_bounds(rec)  # reject malformed records before hashing
        h = hashlib.sha512(rec.encode("utf-8")).hexdigest()
        for k in range(4):
            limbs[k] = (limbs[k] + int(h[k * 12 : (k + 1) * 12], 16)) % SET_DIGEST_MOD
    return {
        "algorithm": SET_DIGEST_ALGORITHM,
        "count": len(records),
        "limbs": [str(x) for x in limbs],
    }


def build_mixed_rsc(records: Sequence[str], source_url: str, generation_id: str) -> str:
    lines = [
        "# Generated data-only RSC for manual/audit use.",
        f"# Source: {source_url}",
        f"# Generation: {generation_id}",
        f'/ip firewall address-list remove [find where list="{LIST_MIXED_RSC}"]',
        "/ip firewall address-list",
    ]
    for rec in sorted(records, key=record_sort_key):
        # Validate before interpolating into a RouterOS command file.
        record_bounds(rec)
        lines.append(
            f"/ip firewall address-list add list={LIST_MIXED_RSC} address={rec} "
            f'comment="CN_IP_NEW_{generation_id[:12]}"'
        )
    return "\n".join(lines) + "\n"


def build_record_shards(
    records: Sequence[str],
    *,
    generation_id: str,
    shard_directory: Path,
    shard_prefix: str,
    shard_size: int = 1000,
) -> tuple[list[tuple[Path, str]], list[dict]]:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", shard_prefix):
        raise ValidationError("shard prefix contains unsupported characters")
    if not 1 <= shard_size <= 1000:
        raise ValidationError("shard size must be between 1 and 1000")
    ordered = sorted(records, key=record_sort_key)
    total_parts = (len(ordered) + shard_size - 1) // shard_size
    files: list[tuple[Path, str]] = []
    metadata: list[dict] = []
    for offset in range(0, len(ordered), shard_size):
        part = offset // shard_size + 1
        entries = ordered[offset : offset + shard_size]
        payload = {
            "schema_version": SCHEMA_MIXED,
            "representation": "mixed",
            "generation_id": generation_id,
            "part": part,
            "parts": total_parts,
            "entries": entries,
            "entries_sha512": canonical_records_sha512(entries),
        }
        text = routeros_json_dumps(
            payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ) + "\n"
        encoded = text.encode("utf-8")
        if len(encoded) > MAX_ROUTEROS_USER_OUTPUT_BYTES:
            raise ValidationError(
                f"mixed shard {part} is {len(encoded)} bytes, RouterOS as-value limit is "
                f"{MAX_ROUTEROS_USER_OUTPUT_BYTES}"
            )
        path = shard_directory / f"{shard_prefix}{part:02d}.json"
        files.append((path, text))
        metadata.append(
            {
                "part": part,
                "path": path.name,
                "entries": len(entries),
                "bytes": len(encoded),
                "sha512": hashlib.sha512(encoded).hexdigest(),
                "first": entries[0],
                "last": entries[-1],
            }
        )
    return files, metadata


def write_record_shards(
    files: Sequence[tuple[Path, str]], *, shard_directory: Path, shard_prefix: str
) -> None:
    expected = {path.resolve() for path, _ in files}
    stale_pattern = re.compile(rf"{re.escape(shard_prefix)}\d+\.json")
    if shard_directory.exists():
        for candidate in shard_directory.iterdir():
            if (
                candidate.is_file()
                and stale_pattern.fullmatch(candidate.name)
                and candidate.resolve() not in expected
            ):
                candidate.unlink()
    for path, text in files:
        _atomic_write(path, text)


def _read_manifest(path: Path) -> dict:
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"could not read manifest {path}: {exc}") from exc
    if manifest.get("schema_version") != 2:
        raise ValidationError("base CIDR manifest must be schema_version 2")
    return manifest


def validate_cidr_and_manifest(
    networks: Sequence[ipaddress.IPv4Network],
    manifest: dict,
    *,
    minimum_original_entries: int = 0,
    maximum_original_entries: int = 10**9,
) -> None:
    entries = manifest.get("entries", {})
    if entries.get("count") != len(networks):
        raise ValidationError("CIDR RSC entry count differs from manifest")
    cov = sum(n.num_addresses for n in networks)
    if entries.get("ipv4_address_coverage") != cov:
        raise ValidationError("CIDR RSC coverage differs from manifest")
    if not minimum_original_entries <= len(networks) <= maximum_original_entries:
        raise ValidationError(
            f"original CIDR count {len(networks)} outside configured range "
            f"[{minimum_original_entries},{maximum_original_entries}]"
        )
    source_hash = manifest.get("source", {}).get("canonical_sha256")
    expected_hash = canonical_sha256(
        sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))
    )
    if source_hash != expected_hash:
        raise ValidationError("CIDR RSC canonical SHA-256 differs from manifest source hash")


def validate_mixed_counts(mixed: dict) -> None:
    """Validate compressed counts using representation-aware rules, not 3500-6000."""
    original = mixed["original_cidr_count"]
    mixed_count = mixed["mixed_record_count"]
    if mixed["minimal_interval_count"] != mixed_count:
        raise ValidationError("mixed_record_count differs from minimal_interval_count")
    if (mixed["mixed_cidr_records"] + mixed["mixed_range_records"] + mixed["mixed_single_records"]) != mixed_count:
        raise ValidationError("mixed record type counts do not add up")
    if not 0 < mixed_count <= original:
        raise ValidationError("compressed record count must be positive and <= original CIDR count")
    # In the 44-generation audit, compression ratio was ~0.69. Use a wide structural
    # sanity band rather than applying the raw CIDR 3500-6000 threshold to mixed records.
    if mixed_count * 5 < original:
        raise ValidationError("compressed record count is implausibly small vs original CIDR count")


# ---------------------------------------------------------------------------
# Latest (daily) mixed artifacts
# ---------------------------------------------------------------------------


def build_latest_mixed(
    *,
    cidr_rsc_path: Path,
    manifest_path: Path,
    mixed_rsc_path: Path,
    mixed_shards_directory: Path,
    mixed_shards_prefix: str,
    mixed_manifest_path: Path,
    shard_size: int = 1000,
    minimum_original_entries: int = 0,
    maximum_original_entries: int = 10**9,
) -> dict:
    manifest = _read_manifest(manifest_path)
    networks = parse_cidr_rsc(cidr_rsc_path)
    validate_cidr_and_manifest(
        networks,
        manifest,
        minimum_original_entries=minimum_original_entries,
        maximum_original_entries=maximum_original_entries,
    )
    mixed = build_mixed_representation(networks)
    validate_mixed_counts(mixed)
    generation_id = str(manifest["generation_id"])
    source_url = str(manifest.get("source", {}).get("url", ""))
    rsc_text = build_mixed_rsc(mixed["records"], source_url, generation_id)
    rsc_bytes = rsc_text.encode("utf-8")
    shard_files, shard_metadata = build_record_shards(
        mixed["records"],
        generation_id=generation_id,
        shard_directory=mixed_shards_directory,
        shard_prefix=mixed_shards_prefix,
        shard_size=shard_size,
    )
    mixed_manifest = {
        "schema_version": SCHEMA_MIXED,
        "representation": "mixed",
        "generation_id": generation_id,
        "generated_at_utc": manifest.get("generated_at_utc"),
        "source": manifest.get("source", {}),
        "counts": {
            "original_cidr_count": mixed["original_cidr_count"],
            "minimal_cidr_count": mixed["minimal_cidr_count"],
            "minimal_interval_count": mixed["minimal_interval_count"],
            "mixed_cidr_records": mixed["mixed_cidr_records"],
            "mixed_range_records": mixed["mixed_range_records"],
            "mixed_single_records": mixed["mixed_single_records"],
            "record_count": mixed["mixed_record_count"],
            "ipv4_address_coverage": mixed["coverage"],
        },
        "hashes": {
            "cidr_records_sha512": canonical_cidr_records_sha512(networks),
            "mixed_records_sha512": mixed["records_sha512"],
            "mixed_set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
            "cidr_set_digest_sha512": routeros_set_digest_sha512(
                [str(n) for n in sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))]
            ),
            "mixed_rsc_sha256": hashlib.sha256(rsc_bytes).hexdigest(),
        },
        "artifacts": {
            "mixed_rsc": {
                "path": mixed_rsc_path.name,
                "bytes": len(rsc_bytes),
                "sha256": hashlib.sha256(rsc_bytes).hexdigest(),
                "target_list": LIST_MIXED_RSC,
                "manual_only": True,
            },
            "mixed_json_shards": {
                "format": "json",
                "schema_version": SCHEMA_MIXED,
                "maximum_entries_per_shard": shard_size,
                "maximum_bytes_per_shard": MAX_ROUTEROS_USER_OUTPUT_BYTES,
                "parts": len(shard_files),
                "total_entries": mixed["mixed_record_count"],
                "files": shard_metadata,
            },
        },
        "validation": {
            "set_equivalent_to_cidr": True,
            "original_minus_mixed_addresses": 0,
            "mixed_minus_original_addresses": 0,
            "duplicates": 0,
            "overlaps": 0,
            "short_ranges_rejected": True,
            "result": "passed",
        },
    }
    _atomic_write(mixed_rsc_path, rsc_text)
    write_record_shards(
        shard_files,
        shard_directory=mixed_shards_directory,
        shard_prefix=mixed_shards_prefix,
    )
    _atomic_write(
        mixed_manifest_path,
        routeros_json_dumps(
            mixed_manifest, ensure_ascii=False, indent=2, sort_keys=True
        )
        + "\n",
    )
    return mixed_manifest


# ---------------------------------------------------------------------------
# Monthly release snapshots + direct deltas
# ---------------------------------------------------------------------------


def _release_snapshot_path(monthly_dir: Path, release_id: str) -> Path:
    return monthly_dir / "releases" / f"{release_id}.json"


def _delta_filename(from_release: str, to_release: str) -> str:
    return f"{from_release}__to__{to_release}.json"


def write_index_companion(monthly_dir: Path, index_text: str) -> Path:
    """Write tiny companion containing raw index SHA-512 and byte count."""
    raw = index_text.encode("utf-8")
    path = monthly_dir / "cn_ip_monthly_manifest.sha512"
    _atomic_write(path, f"{hashlib.sha512(raw).hexdigest()} {len(raw)}\n")
    return path


def _validate_release_id(release_id: str) -> None:
    if not re.fullmatch(r"(?:\d{4}-(?:0[1-9]|1[0-2])|migration-[A-Za-z0-9._-]{3,40})", release_id):
        raise ValidationError(
            f"invalid release_id {release_id!r}; expected YYYY-MM or migration-<label>"
        )


def records_coverage(records: Sequence[str]) -> int:
    return sum(b - a + 1 for a, b in (record_bounds(r) for r in records))


def _merged_record_intervals(records: Sequence[str]) -> list[tuple[int, int]]:
    ints = sorted(record_bounds(r) for r in records)
    out: list[list[int]] = []
    for a, b in ints:
        if out and a <= out[-1][1] + 1:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def set_diff_ipv4_coverage(from_records: Sequence[str], to_records: Sequence[str]) -> dict:
    """Exact active->target address coverage added/removed/overlap (not net-only)."""
    a = _merged_record_intervals(from_records)
    b = _merged_record_intervals(to_records)
    i = j = 0
    overlap = 0
    while i < len(a) and j < len(b):
        lo = max(a[i][0], b[j][0])
        hi = min(a[i][1], b[j][1])
        if lo <= hi:
            overlap += hi - lo + 1
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    from_cov = sum(x[1] - x[0] + 1 for x in a)
    to_cov = sum(x[1] - x[0] + 1 for x in b)
    added = to_cov - overlap
    removed = from_cov - overlap
    if to_cov - from_cov != added - removed or added < 0 or removed < 0:
        raise ValidationError("IPv4 added/removed coverage algebra check failed")
    return {
        "from_coverage": from_cov,
        "to_coverage": to_cov,
        "overlap_coverage": overlap,
        "added_ipv4_addresses": added,
        "removed_ipv4_addresses": removed,
    }


def _load_release(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"could not read release {path}: {exc}") from exc
    if data.get("schema_version") != SCHEMA_MIXED or data.get("representation") != "mixed":
        raise ValidationError(f"unexpected release snapshot schema in {path}")
    records = data.get("records")
    if not isinstance(records, list) or not records:
        raise ValidationError(f"release snapshot has no records: {path}")
    if data.get("records_sha512") != canonical_records_sha512(records):
        raise ValidationError(f"release snapshot records hash mismatch: {path}")
    return data


def _delta_between(from_records: Sequence[str], to_records: Sequence[str]) -> dict:
    old, new = set(from_records), set(to_records)
    added = sorted(new - old, key=record_sort_key)
    removed = sorted(old - new, key=record_sort_key)
    # Prove exact set algebra: (old - removed) U added == new.
    rebuilt = (old - set(removed)) | set(added)
    if rebuilt != new:
        raise ValidationError("internal delta set algebra check failed")
    cov = set_diff_ipv4_coverage(from_records, to_records)
    return {
        "added": added,
        "removed": removed,
        "added_ipv4_addresses": cov["added_ipv4_addresses"],
        "removed_ipv4_addresses": cov["removed_ipv4_addresses"],
        "overlap_ipv4_addresses": cov["overlap_coverage"],
    }


def publish_monthly_release(
    *,
    cidr_rsc_path: Path,
    manifest_path: Path,
    monthly_dir: Path,
    release_id: str,
    published_at_utc: str | None = None,
    retain_previous: int = DEFAULT_RETAIN_PREVIOUS,
    minimum_original_entries: int = 0,
    maximum_original_entries: int = 10**9,
) -> dict:
    """Publish an immutable monthly release and deltas from recent prior releases.

    A repeated call with an existing release_id is idempotent only if generation and
    records are identical; a different payload is rejected (never overwritten).
    The previous index is not replaced if validation or generation fails before write.
    """
    _validate_release_id(release_id)
    if retain_previous < 1:
        raise ValidationError("retain_previous must be >= 1")
    manifest = _read_manifest(manifest_path)
    networks = parse_cidr_rsc(cidr_rsc_path)
    validate_cidr_and_manifest(
        networks,
        manifest,
        minimum_original_entries=minimum_original_entries,
        maximum_original_entries=maximum_original_entries,
    )
    mixed = build_mixed_representation(networks)
    validate_mixed_counts(mixed)
    generation_id = str(manifest["generation_id"])
    published_at = published_at_utc or (
        datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )
    # Validate UTC format/timezone.
    try:
        datetime.fromisoformat(published_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("published_at_utc must be ISO-8601 UTC") from exc

    monthly_dir.mkdir(parents=True, exist_ok=True)
    releases_dir = monthly_dir / "releases"
    deltas_dir = monthly_dir / "deltas"
    releases_dir.mkdir(parents=True, exist_ok=True)
    deltas_dir.mkdir(parents=True, exist_ok=True)
    index_path = monthly_dir / "cn_ip_monthly_manifest.json"
    previous_index: dict = {}
    if index_path.exists():
        try:
            previous_index = json.loads(index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValidationError("existing monthly index is not valid JSON") from exc

    snapshot = {
        "schema_version": SCHEMA_MIXED,
        "representation": "mixed",
        "release_id": release_id,
        "generation_id": generation_id,
        "generated_at_utc": manifest.get("generated_at_utc"),
        "published_at_utc": published_at,
        "source": manifest.get("source", {}),
        "counts": {
            "original_cidr_count": mixed["original_cidr_count"],
            "minimal_cidr_count": mixed["minimal_cidr_count"],
            "minimal_interval_count": mixed["minimal_interval_count"],
            "mixed_cidr_records": mixed["mixed_cidr_records"],
            "mixed_range_records": mixed["mixed_range_records"],
            "mixed_single_records": mixed["mixed_single_records"],
            "record_count": mixed["mixed_record_count"],
            "ipv4_address_coverage": mixed["coverage"],
        },
        "hashes": {
            "cidr_records_sha512": canonical_cidr_records_sha512(networks),
            "records_sha512": mixed["records_sha512"],
            "set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
        },
        "records_sha512": mixed["records_sha512"],
        "records": mixed["records"],
    }
    snap_path = _release_snapshot_path(monthly_dir, release_id)
    if snap_path.exists():
        existing = _load_release(snap_path)
        if (
            existing.get("generation_id") != generation_id
            or existing.get("records_sha512") != mixed["records_sha512"]
            or existing.get("records") != mixed["records"]
        ):
            raise ValidationError(
                f"release {release_id} already exists with a different immutable payload"
            )
        # Idempotent existing release: return existing index if present, unchanged.
        if previous_index:
            return previous_index
        snapshot = existing
    else:
        snap_text = routeros_json_dumps(
            snapshot, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ) + "\n"
        if len(snap_text.encode("utf-8")) > MAX_ROUTEROS_USER_OUTPUT_BYTES:
            # Snapshot is downloaded to a file in maintenance mode, not via as-value;
            # keep it explicit and safe for file transfer.
            pass
        _atomic_write(snap_path, snap_text)

    # Build ordered list of prior releases from previous index (newest first metadata).
    prior_meta: list[dict] = list(previous_index.get("releases", []))
    # Exclude current release id from prior list if retry.
    prior_meta = [r for r in prior_meta if r.get("release_id") != release_id]
    prior_meta.sort(key=lambda r: (r.get("published_at_utc", ""), r.get("release_id", "")))
    # Keep at most retain_previous prior releases; these are the direct delta sources.
    deltas_meta: list[dict] = []
    for prior in prior_meta[-retain_previous:]:
        prior_path = _release_snapshot_path(monthly_dir, prior["release_id"])
        if not prior_path.exists():
            raise ValidationError(
                f"release history unavailable: {prior_path} required for direct delta"
            )
        old_snap = _load_release(prior_path)
        delta = _delta_between(old_snap["records"], mixed["records"])
        payload = {
            "schema_version": SCHEMA_DELTA,
            "from_release": prior["release_id"],
            "to_release": release_id,
            "from_generation": old_snap["generation_id"],
            "to_generation": generation_id,
            "from_count": len(old_snap["records"]),
            "to_count": len(mixed["records"]),
            "from_coverage": old_snap["counts"]["ipv4_address_coverage"],
            "to_coverage": mixed["coverage"],
            "from_records_sha512": old_snap["records_sha512"],
            "to_records_sha512": mixed["records_sha512"],
            "from_set_digest_sha512": old_snap.get("set_digest_sha512")
            or old_snap.get("hashes", {}).get("set_digest_sha512"),
            "to_set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
            "added": delta["added"],
            "removed": delta["removed"],
            "added_count": len(delta["added"]),
            "removed_count": len(delta["removed"]),
            "added_ipv4_addresses": delta["added_ipv4_addresses"],
            "removed_ipv4_addresses": delta["removed_ipv4_addresses"],
            "overlap_ipv4_addresses": delta["overlap_ipv4_addresses"],
        }
        delta_text = routeros_json_dumps(
            payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        ) + "\n"
        delta_bytes = delta_text.encode("utf-8")
        if len(delta_bytes) > MAX_ROUTEROS_USER_OUTPUT_BYTES:
            raise ValidationError(
                f"delta {prior['release_id']}->{release_id} exceeds RouterOS as-value 60KB limit"
            )
        delta_path = deltas_dir / _delta_filename(prior["release_id"], release_id)
        _atomic_write(delta_path, delta_text)
        deltas_meta.append(
            {
                "from_release": prior["release_id"],
                "to_release": release_id,
                "from_generation": old_snap["generation_id"],
                "to_generation": generation_id,
                "from_count": len(old_snap["records"]),
                "to_count": len(mixed["records"]),
                "from_coverage": old_snap["counts"]["ipv4_address_coverage"],
                "to_coverage": mixed["coverage"],
                "added_count": len(delta["added"]),
                "removed_count": len(delta["removed"]),
                "added_ipv4_addresses": delta["added_ipv4_addresses"],
                "removed_ipv4_addresses": delta["removed_ipv4_addresses"],
                "overlap_ipv4_addresses": delta["overlap_ipv4_addresses"],
                "bytes": len(delta_bytes),
                "sha256": hashlib.sha256(delta_bytes).hexdigest(),
                "sha512": hashlib.sha512(delta_bytes).hexdigest(),
                "path": delta_path.relative_to(monthly_dir).as_posix(),
                "to_records_sha512": mixed["records_sha512"],
                "to_set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
            }
        )

    def _meta(rel_id: str, snap: dict) -> dict:
        return {
            "release_id": rel_id,
            "generation_id": snap["generation_id"],
            "generated_at_utc": snap["generated_at_utc"],
            "published_at_utc": snap["published_at_utc"],
            "record_count": snap["counts"]["record_count"],
            "ipv4_address_coverage": snap["counts"]["ipv4_address_coverage"],
            "records_sha512": snap["records_sha512"],
            "set_digest_sha512": snap.get("set_digest_sha512")
            or snap.get("hashes", {}).get("set_digest_sha512"),
            "snapshot_path": _release_snapshot_path(monthly_dir, rel_id).relative_to(monthly_dir).as_posix(),
        }

    releases_meta = []
    for prior in prior_meta:
        pp = _release_snapshot_path(monthly_dir, prior["release_id"])
        if pp.exists():
            releases_meta.append(_meta(prior["release_id"], _load_release(pp)))
    releases_meta.append(_meta(release_id, snapshot))
    releases_meta.sort(key=lambda r: (r["published_at_utc"], r["release_id"]))
    # Keep current + retain_previous old entries.
    releases_meta = releases_meta[-(retain_previous + 1):]
    index = {
        "schema_version": SCHEMA_MONTHLY,
        "representation": "mixed",
        "release_id": release_id,
        "generation_id": generation_id,
        "published_at_utc": snapshot["published_at_utc"],
        "latest": _meta(release_id, snapshot),
        "counts": snapshot["counts"],
        "hashes": snapshot["hashes"],
        "releases": releases_meta,
        "deltas": deltas_meta,
        "retention": {"max_previous_releases": retain_previous},
    }
    index_text = routeros_json_dumps(
        index, ensure_ascii=False, indent=2, sort_keys=True
    ) + "\n"
    _atomic_write(index_path, index_text)
    write_index_companion(monthly_dir, index_text)

    # Prune only unreferenced monthly snapshots/deltas after the new index is durable.
    keep_rel = {r["release_id"] for r in releases_meta}
    for p in releases_dir.glob("*.json"):
        if p.stem not in keep_rel:
            p.unlink()
    keep_delta = {Path(d["path"]).name for d in deltas_meta}
    for p in deltas_dir.glob("*.json"):
        if p.name not in keep_delta:
            p.unlink()
    return index


def publish_monthly_from_snapshot_files(
    *,
    monthly_dir: Path,
    release_id: str,
    published_at_utc: str,
    records: Sequence[str],
    generation_id: str,
    generated_at_utc: str,
    original_cidr_count: int,
    ipv4_address_coverage: int,
    retain_previous: int = DEFAULT_RETAIN_PREVIOUS,
) -> dict:
    """Test/helper path to seed historical monthly releases from canonical mixed records.

    Production generator should use publish_monthly_release() from fresh validated
    CIDR artifacts; this helper validates records/equivalence-like invariants and
    shares the immutable snapshot/delta logic for regression fixtures.
    """
    _validate_release_id(release_id)
    records_sorted = sorted(records, key=record_sort_key)
    if len(set(records_sorted)) != len(records_sorted):
        raise ValidationError("duplicate records in monthly snapshot")
    # Validate coverage equals sum of record intervals.
    total = sum(b - a + 1 for a, b in (record_bounds(r) for r in records_sorted))
    if total != ipv4_address_coverage:
        raise ValidationError("snapshot coverage mismatch")
    # Build a temporary synthetic CIDR set? For test fixture, write to monthly structure directly.
    # Reuse loader/delta logic by constructing snapshot and running shared implementation below.
    # Simpler: call internal helper that operates on prepared snapshot.
    return _publish_prebuilt_monthly(
        monthly_dir=monthly_dir,
        release_id=release_id,
        published_at_utc=published_at_utc,
        snapshot={
            "schema_version": SCHEMA_MIXED,
            "representation": "mixed",
            "release_id": release_id,
            "generation_id": generation_id,
            "generated_at_utc": generated_at_utc,
            "published_at_utc": published_at_utc,
            "counts": {
                "original_cidr_count": original_cidr_count,
                "minimal_cidr_count": original_cidr_count,
                "minimal_interval_count": len(records_sorted),
                "mixed_cidr_records": sum(1 for r in records_sorted if "/" in r),
                "mixed_range_records": sum(1 for r in records_sorted if "-" in r),
                "mixed_single_records": sum(1 for r in records_sorted if "/" not in r and "-" not in r),
                "record_count": len(records_sorted),
                "ipv4_address_coverage": ipv4_address_coverage,
            },
            "hashes": {
                "records_sha512": canonical_records_sha512(records_sorted),
                "set_digest_sha512": routeros_set_digest_sha512(records_sorted),
            },
            "records_sha512": canonical_records_sha512(records_sorted),
            "set_digest_sha512": routeros_set_digest_sha512(records_sorted),
            "records": records_sorted,
        },
        retain_previous=retain_previous,
    )


def _publish_prebuilt_monthly(
    *,
    monthly_dir: Path,
    release_id: str,
    published_at_utc: str,
    snapshot: dict,
    retain_previous: int,
) -> dict:
    """Shared core for prebuilt snapshots (used by test history seeding)."""
    monthly_dir.mkdir(parents=True, exist_ok=True)
    releases_dir = monthly_dir / "releases"
    deltas_dir = monthly_dir / "deltas"
    releases_dir.mkdir(exist_ok=True)
    deltas_dir.mkdir(exist_ok=True)
    index_path = monthly_dir / "cn_ip_monthly_manifest.json"
    prev_index = {}
    if index_path.exists():
        prev_index = json.loads(index_path.read_text(encoding="utf-8"))
    snap_path = _release_snapshot_path(monthly_dir, release_id)
    if snap_path.exists():
        old = _load_release(snap_path)
        if old.get("generation_id") != snapshot["generation_id"] or old.get("records") != snapshot["records"]:
            raise ValidationError(f"release {release_id} already exists with different content")
        snapshot = old
    else:
        _atomic_write(
            snap_path,
            routeros_json_dumps(snapshot, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            + "\n",
        )
    prior = [r for r in prev_index.get("releases", []) if r.get("release_id") != release_id]
    prior.sort(key=lambda r: (r.get("published_at_utc", ""), r.get("release_id", "")))
    deltas_meta = []
    for p in prior[-retain_previous:]:
        old = _load_release(_release_snapshot_path(monthly_dir, p["release_id"]))
        d = _delta_between(old["records"], snapshot["records"])
        payload = {
            "schema_version": SCHEMA_DELTA,
            "from_release": p["release_id"],
            "to_release": release_id,
            "from_generation": old["generation_id"],
            "to_generation": snapshot["generation_id"],
            "from_count": len(old["records"]),
            "to_count": len(snapshot["records"]),
            "from_coverage": old["counts"]["ipv4_address_coverage"],
            "to_coverage": snapshot["counts"]["ipv4_address_coverage"],
            "from_records_sha512": old["records_sha512"],
            "to_records_sha512": snapshot["records_sha512"],
            "from_set_digest_sha512": old.get("set_digest_sha512")
            or old.get("hashes", {}).get("set_digest_sha512"),
            "to_set_digest_sha512": snapshot.get("set_digest_sha512")
            or snapshot.get("hashes", {}).get("set_digest_sha512"),
            "added": d["added"],
            "removed": d["removed"],
            "added_count": len(d["added"]),
            "removed_count": len(d["removed"]),
            "added_ipv4_addresses": d["added_ipv4_addresses"],
            "removed_ipv4_addresses": d["removed_ipv4_addresses"],
            "overlap_ipv4_addresses": d["overlap_ipv4_addresses"],
        }
        text = routeros_json_dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n"
        if len(text.encode()) > MAX_ROUTEROS_USER_OUTPUT_BYTES:
            raise ValidationError("delta exceeds 60KB RouterOS as-you limit")
        path = deltas_dir / _delta_filename(p["release_id"], release_id)
        _atomic_write(path, text)
        deltas_meta.append(
            {
                "from_release": p["release_id"],
                "to_release": release_id,
                "from_generation": old["generation_id"],
                "to_generation": snapshot["generation_id"],
                "from_count": len(old["records"]),
                "to_count": len(snapshot["records"]),
                "from_coverage": old["counts"]["ipv4_address_coverage"],
                "to_coverage": snapshot["counts"]["ipv4_address_coverage"],
                "added_count": len(d["added"]),
                "removed_count": len(d["removed"]),
                "added_ipv4_addresses": d["added_ipv4_addresses"],
                "removed_ipv4_addresses": d["removed_ipv4_addresses"],
                "overlap_ipv4_addresses": d["overlap_ipv4_addresses"],
                "bytes": len(text.encode()),
                "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "sha512": hashlib.sha512(text.encode()).hexdigest(),
                "path": path.relative_to(monthly_dir).as_posix(),
                "to_records_sha512": snapshot["records_sha512"],
                "to_set_digest_sha512": snapshot.get("set_digest_sha512"),
            }
        )

    def meta(rel_id: str, snap: dict) -> dict:
        return {
            "release_id": rel_id,
            "generation_id": snap["generation_id"],
            "generated_at_utc": snap.get("generated_at_utc"),
            "published_at_utc": snap["published_at_utc"],
            "record_count": snap["counts"]["record_count"],
            "ipv4_address_coverage": snap["counts"]["ipv4_address_coverage"],
            "records_sha512": snap["records_sha512"],
            "set_digest_sha512": snap.get("set_digest_sha512")
            or snap.get("hashes", {}).get("set_digest_sha512"),
            "snapshot_path": _release_snapshot_path(monthly_dir, rel_id).relative_to(monthly_dir).as_posix(),
        }

    releases = [meta(p["release_id"], _load_release(_release_snapshot_path(monthly_dir, p["release_id"]))) for p in prior if _release_snapshot_path(monthly_dir, p["release_id"]).exists()]
    releases.append(meta(release_id, snapshot))
    releases.sort(key=lambda x: (x["published_at_utc"], x["release_id"]))
    releases = releases[-(retain_previous + 1):]
    index = {
        "schema_version": SCHEMA_MONTHLY,
        "representation": "mixed",
        "release_id": release_id,
        "generation_id": snapshot["generation_id"],
        "published_at_utc": snapshot["published_at_utc"],
        "latest": meta(release_id, snapshot),
        "counts": snapshot["counts"],
        "hashes": snapshot["hashes"],
        "releases": releases,
        "deltas": deltas_meta,
        "retention": {"max_previous_releases": retain_previous},
    }
    _atomic_write(index_path, routeros_json_dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n")
    index_text2 = routeros_json_dumps(index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    write_index_companion(monthly_dir, index_text2)
    keep_rel = {r["release_id"] for r in releases}
    for pth in releases_dir.glob("*.json"):
        if pth.stem not in keep_rel:
            pth.unlink()
    keep_d = {Path(d["path"]).name for d in deltas_meta}
    for pth in deltas_dir.glob("*.json"):
        if pth.name not in keep_d:
            pth.unlink()
    return index


def _rel_meta(rel_id: str, snap: dict) -> dict:
    meta = {
        "release_id": rel_id,
        "generation_id": snap["generation_id"],
        "generated_at_utc": snap.get("generated_at_utc"),
        "published_at_utc": snap["published_at_utc"],
        "record_count": snap["counts"]["record_count"],
        "ipv4_address_coverage": snap["counts"]["ipv4_address_coverage"],
        "records_sha512": snap["records_sha512"],
        "set_digest_sha512": snap.get("set_digest_sha512")
        or snap.get("hashes", {}).get("set_digest_sha512"),
        "snapshot_path": f"releases/{rel_id}.json",
    }
    if snap.get("is_migration_baseline"):
        meta["is_migration_baseline"] = True
        meta["kind"] = "migration_baseline"
    return meta


def seed_migration_baseline(
    *,
    cidr_rsc_path: Path,
    manifest_path: Path,
    monthly_dir: Path,
    baseline_id: str,
    published_at_utc: str,
    retain_previous: int = DEFAULT_RETAIN_PREVIOUS,
    minimum_original_entries: int = 3500,
    maximum_original_entries: int = 6000,
) -> dict:
    """Insert immutable migration baseline into existing monthly history and
    rebuild direct baseline->latest deltas (plus other retained prior deltas)."""
    _validate_release_id(baseline_id)
    if not baseline_id.startswith("migration-"):
        raise ValidationError("migration baseline release_id must start with 'migration-'")
    manifest = _read_manifest(manifest_path)
    networks = parse_cidr_rsc(cidr_rsc_path)
    validate_cidr_and_manifest(
        networks, manifest,
        minimum_original_entries=minimum_original_entries,
        maximum_original_entries=maximum_original_entries,
    )
    mixed = build_mixed_representation(networks)
    validate_mixed_counts(mixed)
    try:
        published_dt = datetime.fromisoformat(published_at_utc.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("published_at_utc must be ISO-8601 UTC") from exc
    if not published_at_utc.endswith("Z"):
        raise ValidationError("published_at_utc must use Z/UTC")
    index_path = monthly_dir / "cn_ip_monthly_manifest.json"
    if not index_path.exists():
        raise ValidationError("seed-migration-baseline requires an existing monthly index/latest")
    index = json.loads(index_path.read_text(encoding="utf-8"))
    latest = index.get("latest")
    if not latest:
        raise ValidationError("existing monthly index has no latest")
    latest_id = latest["release_id"]
    latest_dt = datetime.fromisoformat(latest["published_at_utc"].replace("Z", "+00:00"))
    if published_dt >= latest_dt:
        raise ValidationError("migration baseline published_at_utc must be earlier than current latest")
    baseline_snapshot = {
        "schema_version": SCHEMA_MIXED,
        "representation": "mixed",
        "release_id": baseline_id,
        "is_migration_baseline": True,
        "kind": "migration_baseline",
        "generation_id": str(manifest["generation_id"]),
        "generated_at_utc": manifest.get("generated_at_utc"),
        "published_at_utc": published_at_utc,
        "source": manifest.get("source", {}),
        "counts": {
            "original_cidr_count": mixed["original_cidr_count"],
            "minimal_cidr_count": mixed["minimal_cidr_count"],
            "minimal_interval_count": mixed["minimal_interval_count"],
            "mixed_cidr_records": mixed["mixed_cidr_records"],
            "mixed_range_records": mixed["mixed_range_records"],
            "mixed_single_records": mixed["mixed_single_records"],
            "record_count": mixed["mixed_record_count"],
            "ipv4_address_coverage": mixed["coverage"],
        },
        "hashes": {
            "cidr_records_sha512": canonical_cidr_records_sha512(networks),
            "records_sha512": mixed["records_sha512"],
            "set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
        },
        "records_sha512": mixed["records_sha512"],
        "set_digest_sha512": routeros_set_digest_sha512(mixed["records"]),
        "records": mixed["records"],
    }
    releases_dir = monthly_dir / "releases"
    deltas_dir = monthly_dir / "deltas"
    releases_dir.mkdir(parents=True, exist_ok=True)
    deltas_dir.mkdir(parents=True, exist_ok=True)
    snap_path = _release_snapshot_path(monthly_dir, baseline_id)
    if snap_path.exists():
        old = _load_release(snap_path)
        if (old.get("generation_id") != baseline_snapshot["generation_id"] or
                old.get("records") != baseline_snapshot["records"]):
            raise ValidationError(f"baseline release {baseline_id} exists with different content")
    else:
        _atomic_write(
            snap_path,
            routeros_json_dumps(baseline_snapshot, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            + "\n",
        )
    all_snaps: dict[str, dict] = {}
    for meta in index.get("releases", []):
        rid = meta["release_id"]
        p = _release_snapshot_path(monthly_dir, rid)
        if not p.exists():
            raise ValidationError(f"existing release snapshot missing: {p}")
        all_snaps[rid] = _load_release(p)
    all_snaps[baseline_id] = _load_release(snap_path)
    ordered = sorted(
        all_snaps.values(),
        key=lambda s: (s["published_at_utc"], s["release_id"]),
    )
    # Keep latest + up to retain_previous older releases. The existing latest must win.
    ordered = [s for s in ordered if s["published_at_utc"] <= latest.get("published_at_utc", "")]
    if not any(s["release_id"] == latest_id for s in ordered):
        raise ValidationError("current latest release not present in rebuilt history")
    ordered = ordered[-(retain_previous + 1):]
    if not any(s["release_id"] == latest_id for s in ordered):
        raise ValidationError("baseline insertion would push current latest out of retention")
    target = all_snaps[latest_id]
    deltas_meta = []
    for prior in ordered:
        if prior["release_id"] == latest_id:
            continue
        d = _delta_between(prior["records"], target["records"])
        payload = {
            "schema_version": SCHEMA_DELTA,
            "from_release": prior["release_id"],
            "to_release": latest_id,
            "from_generation": prior["generation_id"],
            "to_generation": target["generation_id"],
            "from_count": len(prior["records"]),
            "to_count": len(target["records"]),
            "from_coverage": prior["counts"]["ipv4_address_coverage"],
            "to_coverage": target["counts"]["ipv4_address_coverage"],
            "from_records_sha512": prior["records_sha512"],
            "to_records_sha512": target["records_sha512"],
            "from_set_digest_sha512": prior.get("set_digest_sha512") or prior.get("hashes", {}).get("set_digest_sha512"),
            "to_set_digest_sha512": target.get("set_digest_sha512") or target.get("hashes", {}).get("set_digest_sha512"),
            "added": d["added"], "removed": d["removed"],
            "added_count": len(d["added"]), "removed_count": len(d["removed"]),
            "added_ipv4_addresses": d["added_ipv4_addresses"],
            "removed_ipv4_addresses": d["removed_ipv4_addresses"],
            "overlap_ipv4_addresses": d["overlap_ipv4_addresses"],
        }
        text = routeros_json_dumps(payload, ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n"
        raw = text.encode("utf-8")
        if len(raw) > MAX_ROUTEROS_USER_OUTPUT_BYTES:
            raise ValidationError(f"delta {prior['release_id']}->{latest_id} exceeds 60KB limit")
        dp = deltas_dir / _delta_filename(prior["release_id"], latest_id)
        _atomic_write(dp, text)
        deltas_meta.append({
            "from_release": prior["release_id"], "to_release": latest_id,
            "from_generation": prior["generation_id"], "to_generation": target["generation_id"],
            "from_count": len(prior["records"]), "to_count": len(target["records"]),
            "from_coverage": prior["counts"]["ipv4_address_coverage"],
            "to_coverage": target["counts"]["ipv4_address_coverage"],
            "added_count": len(d["added"]), "removed_count": len(d["removed"]),
            "added_ipv4_addresses": d["added_ipv4_addresses"],
            "removed_ipv4_addresses": d["removed_ipv4_addresses"],
            "overlap_ipv4_addresses": d["overlap_ipv4_addresses"],
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "sha512": hashlib.sha512(raw).hexdigest(),
            "path": dp.relative_to(monthly_dir).as_posix(),
            "to_records_sha512": target["records_sha512"],
            "to_set_digest_sha512": target.get("set_digest_sha512") or target.get("hashes", {}).get("set_digest_sha512"),
        })
    new_index = {
        "schema_version": SCHEMA_MONTHLY,
        "representation": "mixed",
        "release_id": latest_id,
        "generation_id": target["generation_id"],
        "published_at_utc": target["published_at_utc"],
        "latest": _rel_meta(latest_id, target),
        "counts": target["counts"],
        "hashes": target["hashes"],
        "releases": [_rel_meta(s["release_id"], s) for s in ordered],
        "deltas": deltas_meta,
        "retention": {"max_previous_releases": retain_previous},
        "migration_baseline": _rel_meta(baseline_id, all_snaps[baseline_id]),
    }
    text = routeros_json_dumps(new_index, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    _atomic_write(index_path, text)
    write_index_companion(monthly_dir, text)
    keep_rel = {s["release_id"] for s in ordered}
    for p in releases_dir.glob("*.json"):
        if p.stem not in keep_rel:
            p.unlink()
    keep_d = {Path(d["path"]).name for d in deltas_meta}
    for p in deltas_dir.glob("*.json"):
        if p.name not in keep_d:
            p.unlink()
    return new_index


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_common_source_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cidr-rsc", type=Path, required=True)
    p.add_argument("--manifest", type=Path, required=True)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)

    latest = sub.add_parser("build-latest", help="build mixed latest data artifacts")
    _add_common_source_args(latest)
    latest.add_argument("--mixed-rsc", type=Path, required=True)
    latest.add_argument("--mixed-shards-directory", type=Path, default=Path("."))
    latest.add_argument("--mixed-shards-prefix", default="cn_ip_mixed_part_")
    latest.add_argument("--mixed-manifest", type=Path, required=True)
    latest.add_argument("--shard-size", type=int, default=1000)
    latest.add_argument("--minimum-original-entries", type=int, default=3500)
    latest.add_argument("--maximum-original-entries", type=int, default=6000)

    monthly = sub.add_parser("publish-monthly", help="publish immutable monthly release + deltas")
    _add_common_source_args(monthly)
    monthly.add_argument("--monthly-dir", type=Path, default=Path("cn_ip_monthly"))
    monthly.add_argument("--release-id", required=True)
    monthly.add_argument("--published-at-utc")
    monthly.add_argument("--retain-previous", type=int, default=DEFAULT_RETAIN_PREVIOUS)
    monthly.add_argument("--minimum-original-entries", type=int, default=3500)
    monthly.add_argument("--maximum-original-entries", type=int, default=6000)

    seed = sub.add_parser(
        "seed-migration-baseline",
        help="insert immutable production migration baseline into existing monthly history",
    )
    _add_common_source_args(seed)
    seed.add_argument("--monthly-dir", type=Path, default=Path("cn_ip_monthly"))
    seed.add_argument("--baseline-id", required=True)
    seed.add_argument("--published-at-utc", required=True)
    seed.add_argument("--retain-previous", type=int, default=DEFAULT_RETAIN_PREVIOUS)
    seed.add_argument("--minimum-original-entries", type=int, default=3500)
    seed.add_argument("--maximum-original-entries", type=int, default=6000)

    return ap.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "build-latest":
            manifest = build_latest_mixed(
                cidr_rsc_path=args.cidr_rsc,
                manifest_path=args.manifest,
                mixed_rsc_path=args.mixed_rsc,
                mixed_shards_directory=args.mixed_shards_directory,
                mixed_shards_prefix=args.mixed_shards_prefix,
                mixed_manifest_path=args.mixed_manifest,
                shard_size=args.shard_size,
                minimum_original_entries=args.minimum_original_entries,
                maximum_original_entries=args.maximum_original_entries,
            )
            print(
                routeros_json_dumps(
                    {
                        "generation_id": manifest["generation_id"],
                        "counts": manifest["counts"],
                        "hashes": manifest["hashes"],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
        elif args.command == "publish-monthly":
            index = publish_monthly_release(
                cidr_rsc_path=args.cidr_rsc,
                manifest_path=args.manifest,
                monthly_dir=args.monthly_dir,
                release_id=args.release_id,
                published_at_utc=args.published_at_utc,
                retain_previous=args.retain_previous,
                minimum_original_entries=args.minimum_original_entries,
                maximum_original_entries=args.maximum_original_entries,
            )
            print(
                routeros_json_dumps(
                    {
                        "release_id": index["release_id"],
                        "generation_id": index["generation_id"],
                        "counts": index["counts"],
                        "releases": len(index["releases"]),
                        "deltas": len(index["deltas"]),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
        elif args.command == "seed-migration-baseline":
            index = seed_migration_baseline(
                cidr_rsc_path=args.cidr_rsc,
                manifest_path=args.manifest,
                monthly_dir=args.monthly_dir,
                baseline_id=args.baseline_id,
                published_at_utc=args.published_at_utc,
                retain_previous=args.retain_previous,
                minimum_original_entries=args.minimum_original_entries,
                maximum_original_entries=args.maximum_original_entries,
            )
            print(
                routeros_json_dumps(
                    {
                        "release_id": index["release_id"],
                        "generation_id": index["generation_id"],
                        "migration_baseline": index["migration_baseline"]["release_id"],
                        "baseline_to_latest_delta": [
                            d["path"] for d in index["deltas"]
                            if d["from_release"] == index["migration_baseline"]["release_id"]
                        ],
                        "deltas": len(index["deltas"]),
                        "releases": len(index["releases"]),
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
        else:
            raise ValidationError(f"unknown command {args.command}")
    except ValidationError as exc:
        raise SystemExit(f"validation failed: {exc}") from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
