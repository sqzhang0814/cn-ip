import hashlib
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from scripts.build_cn_ip import ValidationError, generate
from scripts.build_v3_artifacts import (
    MAX_ROUTEROS_USER_OUTPUT_BYTES,
    _release_snapshot_path,
    build_latest_mixed,
    build_mixed_representation,
    canonical_cidr_records_sha512,
    canonical_records_sha512,
    set_diff_ipv4_coverage,
    routeros_set_digest_sha512,
    parse_cidr_rsc,
    publish_monthly_from_snapshot_files,
    publish_monthly_release,
    record_bounds,
)


SOURCE_URL = "https://example.test/all_cn_cidr.txt"


def nets(*items):
    return [ipaddress.IPv4Network(x) for x in items]


class MixedRepresentationTests(unittest.TestCase):
    def test_single_host_interval_uses_routeros_bare_host_form(self):
        source = nets("198.51.100.7/32", "203.0.113.0/24")
        result = build_mixed_representation(source)
        self.assertEqual(result["records"], ["198.51.100.7", "203.0.113.0/24"])
        self.assertEqual(result["mixed_single_records"], 1)
        self.assertEqual(result["mixed_cidr_records"], 1)
        self.assertEqual(result["mixed_range_records"], 0)
        self.assertEqual(result["coverage"], sum(n.num_addresses for n in source))
        self.assertEqual(result["records_sha512"], canonical_records_sha512(["198.51.100.7", "203.0.113.0/24"]))
        self.assertEqual(routeros_set_digest_sha512(result["records"])["count"], 2)

    def test_actual_added_removed_ipv4_coverage_not_net_only(self):
        old = ["198.51.100.0/24"]
        # Splitting a /24 into two /25s: record ops=3 but actual added/removed addresses=0.
        split = ["198.51.100.0/25", "198.51.100.128/25"]
        ev = set_diff_ipv4_coverage(old, split)
        self.assertEqual(ev["added_ipv4_addresses"], 0)
        self.assertEqual(ev["removed_ipv4_addresses"], 0)
        self.assertEqual(ev["overlap_coverage"], 256)
        # Shrinking /24 to /25: record change one removed+one added but actual added=0/removed=128.
        shrink = ["198.51.100.0/25"]
        ev2 = set_diff_ipv4_coverage(old, shrink)
        self.assertEqual(ev2["added_ipv4_addresses"], 0)
        self.assertEqual(ev2["removed_ipv4_addresses"], 128)
        self.assertEqual(ev2["to_coverage"] - ev2["from_coverage"], ev2["added_ipv4_addresses"] - ev2["removed_ipv4_addresses"])

    def test_merges_adjacent_and_builds_cidr_range_mix(self):
        source = nets(
            "1.0.0.0/25", "1.0.0.128/25",  # -> 1.0.0.0/24 exact CIDR
            "1.0.1.0/24",                 # adjacent -> 1.0.0.0/23 exact CIDR
            "5.10.0.0/24", "5.10.1.0/26",  # adjacent non-prefix -> range
            "198.51.100.0/24",             # exact CIDR
        )
        result = build_mixed_representation(source)
        self.assertEqual(
            result["records"],
            ["1.0.0.0/23", "5.10.0.0-5.10.1.63", "198.51.100.0/24"],
        )
        self.assertEqual(result["original_cidr_count"], 6)
        self.assertEqual(result["minimal_cidr_count"], 4)
        self.assertEqual(result["minimal_interval_count"], 3)
        self.assertEqual(result["mixed_cidr_records"], 2)
        self.assertEqual(result["mixed_range_records"], 1)
        self.assertEqual(result["coverage"], sum(n.num_addresses for n in source))
        # Every generated record parses back to the exact original merged interval.
        self.assertEqual(
            [record_bounds(r) for r in result["records"]],
            [(int(ipaddress.IPv4Address("1.0.0.0")), int(ipaddress.IPv4Address("1.0.1.255"))),
             (int(ipaddress.IPv4Address("5.10.0.0")), int(ipaddress.IPv4Address("5.10.1.63"))),
             (int(ipaddress.IPv4Address("198.51.100.0")), int(ipaddress.IPv4Address("198.51.100.255")))],
        )
        self.assertEqual(result["records_sha512"], canonical_records_sha512(result["records"]))

    def test_rejects_short_ranges_noncanonical_ranges_and_duplicates(self):
        for value in (
            "203.0.113.1-254", "203.0.113.9-203.0.113.1",
            "203.0.113.0-203.0.113.255", "203.0.113.1/24",
            "203.0.113.1/32",  # canonical CIDR actually valid, handled below
        ):
            if value == "203.0.113.1/32":
                self.assertEqual(record_bounds(value), (0xCB007101, 0xCB007101))
                continue
            with self.subTest(value=value), self.assertRaises(ValidationError):
                record_bounds(value)
        with self.assertRaises(ValidationError):
            canonical_records_sha512(["10.0.0.0/24", "10.0.0.0/24"])
        with self.assertRaises(ValidationError):
            build_mixed_representation(nets("10.0.0.0/24", "10.0.0.0/24"))
        with self.assertRaises(ValidationError):
            build_mixed_representation(nets("10.0.0.0/23", "10.0.0.0/24"))

    def test_unchanged_cidr_and_mixed_hashes_are_stable(self):
        source = nets("1.0.0.0/24", "1.0.2.0/24", "1.0.3.0/24")
        a = build_mixed_representation(source)
        b = build_mixed_representation(list(reversed(source)))
        self.assertEqual(a["records"], b["records"])
        self.assertEqual(a["records_sha512"], b["records_sha512"])
        self.assertEqual(a["counts"] if "counts" in a else a["mixed_record_count"], 2)
        self.assertEqual(len(canonical_cidr_records_sha512(source)), 128)


class V3ArtifactBuildTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / "source.txt"
        self.crosscheck = self.root / "crosscheck.txt"
        self.cidr_rsc = self.root / "all_cn_cidr_stage.rsc"
        self.cidr_manifest = self.root / "cn_ip_manifest.json"

    def tearDown(self):
        self.temporary.cleanup()

    def _build_base(self, cidrs, *, when="2026-07-14T00:00:00Z"):
        text = "\n".join(cidrs) + "\n"
        self.source.write_text(text, encoding="utf-8")
        self.crosscheck.write_text(text, encoding="utf-8")
        return generate(
            input_path=self.source,
            output_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            previous_rsc_paths=[],
            previous_manifest_path=None,
            source_url=SOURCE_URL,
            minimum_entries=2,
            maximum_entries=20,
            maximum_count_change_percent=100.0,
            maximum_coverage_change_percent=100.0,
            crosscheck_input_path=self.crosscheck,
            crosscheck_source_url="https://example.test/crosscheck.txt",
            crosscheck_minimum_entries=2,
            crosscheck_maximum_entries=20,
            maximum_primary_not_in_crosscheck_percent=100.0,
            maximum_crosscheck_not_in_primary_percent=100.0,
            minimum_jaccard_percent=0.0,
            shard_directory=self.root,
            shard_prefix="cn_ip_part_",
            shard_size=10,
            generated_at_utc=when,
        )

    def test_build_latest_emits_canonical_mixed_artifacts_and_shards(self):
        base = self._build_base(
            ["1.0.0.0/25", "1.0.0.128/25", "1.0.2.0/24", "1.0.3.0/26", "1.0.10.0/24"]
        )
        manifest = build_latest_mixed(
            cidr_rsc_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            mixed_rsc_path=self.root / "all_cn_mixed.rsc",
            mixed_shards_directory=self.root,
            mixed_shards_prefix="cn_ip_mixed_part_",
            mixed_manifest_path=self.root / "cn_ip_mixed_manifest.json",
            shard_size=2,
        )
        self.assertEqual(manifest["generation_id"], base["generation_id"])
        self.assertEqual(manifest["counts"]["original_cidr_count"], 5)
        self.assertEqual(manifest["counts"]["minimal_interval_count"], 3)
        self.assertEqual(manifest["counts"]["record_count"], 3)
        self.assertIn("mixed_records_sha512", manifest["hashes"])
        shard_dir = self.root
        shards = sorted(shard_dir.glob("cn_ip_mixed_part_*.json"))
        self.assertEqual(len(shards), 2)
        all_entries = []
        for p in shards:
            obj = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(obj["generation_id"], base["generation_id"])
            self.assertLessEqual(len(p.read_bytes()), MAX_ROUTEROS_USER_OUTPUT_BYTES)
            all_entries.extend(obj["entries"])
        self.assertEqual(
            canonical_records_sha512(all_entries), manifest["hashes"]["mixed_records_sha512"]
        )
        self.assertIn(
            'list=CN_IP_V3_STAGE address=1.0.10.0/24',
            (self.root / "all_cn_mixed.rsc").read_text(encoding="utf-8"),
        )

    def test_rejects_tampered_cidr_rsc_against_manifest(self):
        self._build_base(["1.0.0.0/24", "1.0.2.0/24", "1.0.3.0/24"])
        text = self.cidr_rsc.read_text(encoding="utf-8")
        self.cidr_rsc.write_text(text.replace("1.0.3.0/24", "1.0.4.0/24"), encoding="utf-8")
        with self.assertRaises(ValidationError):
            build_latest_mixed(
                cidr_rsc_path=self.cidr_rsc,
                manifest_path=self.cidr_manifest,
                mixed_rsc_path=self.root / "m.rsc",
                mixed_shards_directory=self.root,
                mixed_shards_prefix="mix_",
                mixed_manifest_path=self.root / "m.json",
            )

    def test_monthly_release_is_immutable_and_publishes_when_source_unchanged(self):
        self._build_base(["1.0.0.0/24", "1.0.2.0/24", "1.0.3.0/24"])
        monthly = self.root / "cn_ip_monthly"
        idx1 = publish_monthly_release(
            cidr_rsc_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            monthly_dir=monthly,
            release_id="2026-10",
            published_at_utc="2026-10-01T04:00:00Z",
        )
        self.assertEqual(idx1["release_id"], "2026-10")
        self.assertEqual(len(idx1["deltas"]), 0)
        snap1 = _release_snapshot_path(monthly, "2026-10")
        original = snap1.read_bytes()
        # Same month, same payload -> idempotent, published time is not silently rewritten.
        idx_again = publish_monthly_release(
            cidr_rsc_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            monthly_dir=monthly,
            release_id="2026-10",
            published_at_utc="2026-10-02T04:00:00Z",
        )
        self.assertEqual(idx_again["published_at_utc"], "2026-10-01T04:00:00Z")
        self.assertEqual(snap1.read_bytes(), original)
        # Next month, SAME source data -> new release with explicit new published time/version.
        idx2 = publish_monthly_release(
            cidr_rsc_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            monthly_dir=monthly,
            release_id="2026-11",
            published_at_utc="2026-11-01T04:00:00Z",
        )
        self.assertEqual(idx2["record_id"] if "record_id" in idx2 else idx2["release_id"], "2026-11")
        self.assertEqual(idx2["generation_id"], idx1["generation_id"])
        self.assertNotEqual(idx2["published_at_utc"], idx1["published_at_utc"])
        self.assertEqual(len(idx2["deltas"]), 1)
        self.assertEqual(idx2["deltas"][0]["from_release"], "2026-10")
        self.assertEqual(idx2["deltas"][0]["added_count"], 0)
        self.assertEqual(idx2["deltas"][0]["removed_count"], 0)
        # Attempting to rewrite an existing release with different source must fail.
        self._build_base(
            ["1.0.0.0/24", "1.0.2.0/24", "1.0.4.0/24"], when="2026-11-15T00:00:00Z"
        )
        before_index = (monthly / "cn_ip_monthly_manifest.json").read_bytes()
        with self.assertRaises(ValidationError):
            publish_monthly_release(
                cidr_rsc_path=self.cidr_rsc,
                manifest_path=self.cidr_manifest,
                monthly_dir=monthly,
                release_id="2026-11",
                published_at_utc="2026-11-15T00:00:00Z",
            )
        self.assertEqual((monthly / "cn_ip_monthly_manifest.json").read_bytes(), before_index)

    def test_recent_six_direct_deltas_retention_and_pruning(self):
        monthly = self.root / "cn_ip_monthly"
        # Seed seven monthly releases with changes; each delta must be direct from
        # each recent prior release to current, never a chain of daily diffs.
        # use genuinely canonical mixed records (a /24 range normalized to CIDR is invalid)
        snapshots = []
        for i in range(8):
            year = 2026
            month = i + 1
            records = ["10.0.0.0/24", f"10.0.{i+1}.0/24", "10.0.100.0/24"]
            if i >= 3:
                records = ["10.0.0.0/24", "10.0.100.0-10.0.101.127", f"10.0.{i+1}.0/24"]
            if i >= 6:
                records = ["10.0.0.0/24", "10.0.100.0-10.0.101.127"]
            records = sorted(records, key=record_bounds)
            coverage = sum(b - a + 1 for a, b in map(record_bounds, records))
            idx = publish_monthly_from_snapshot_files(
                monthly_dir=monthly,
                release_id=f"2026-{month:02d}",
                published_at_utc=f"2026-{month:02d}-01T04:00:00Z",
                records=records,
                generation_id=f"{i:016x}",
                generated_at_utc=f"2026-{month:02d}-01T00:00:00Z",
                original_cidr_count=5,
                ipv4_address_coverage=coverage,
                retain_previous=6,
            )
            snapshots.append((f"2026-{month:02d}", records))
        self.assertEqual(idx["release_id"], "2026-08")
        self.assertEqual(len(idx["releases"]), 7)
        self.assertEqual([r["release_id"] for r in idx["releases"]],
                         [f"2026-{m:02d}" for m in range(2, 9)])
        self.assertEqual([d["from_release"] for d in idx["deltas"]],
                         [f"2026-{m:02d}" for m in range(2, 8)])
        for d in idx["deltas"]:
            self.assertEqual(d["to_release"], "2026-08")
            p = monthly / d["path"]
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), d["sha256"])
            payload = json.loads(p.read_text(encoding="utf-8"))
            old = dict(snapshots)[d["from_release"]]
            new = dict(snapshots)["2026-08"]
            self.assertEqual(set(old) - set(payload["removed"]), set(old) & set(new))
            self.assertEqual((set(old) - set(payload["removed"])) | set(payload["added"]), set(new))
        present = {p.stem for p in (monthly / "releases").glob("*.json")}
        self.assertEqual(present, {f"2026-{m:02d}" for m in range(2, 9)})
        deltas_present = {p.name for p in (monthly / "deltas").glob("*.json")}
        self.assertEqual(len(deltas_present), 6)

    def test_missing_history_does_not_overwrite_last_valid_index(self):
        self._build_base(["1.0.0.0/24", "1.0.2.0/24", "1.0.3.0/24"])
        monthly = self.root / "cn_ip_monthly"
        idx1 = publish_monthly_release(
            cidr_rsc_path=self.cidr_rsc,
            manifest_path=self.cidr_manifest,
            monthly_dir=monthly,
            release_id="2026-10",
            published_at_utc="2026-10-01T04:00:00Z",
        )
        # Delete the prior snapshot: next release must fail before replacing index.
        _release_snapshot_path(monthly, "2026-10").unlink()
        before = (monthly / "cn_ip_monthly_manifest.json").read_bytes()
        with self.assertRaises(ValidationError):
            publish_monthly_release(
                cidr_rsc_path=self.cidr_rsc,
                manifest_path=self.cidr_manifest,
                monthly_dir=monthly,
                release_id="2026-11",
                published_at_utc="2026-11-01T04:00:00Z",
            )
        self.assertEqual((monthly / "cn_ip_monthly_manifest.json").read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
