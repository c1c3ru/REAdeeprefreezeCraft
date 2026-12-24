"""Coverage ledger tests; synthetic fixtures only."""
import copy
import hashlib
import io
import json
import pathlib
import tempfile
import unittest
import zipfile

from tools.rea_coverage import (
    CoverageError, measure, reconcile, render, union_size, validate, verify_archive,
)


def fixture(root):
    evidence = root / "docs/coverage/proof.md"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("Synthetic test evidence", encoding="utf-8")
    return {
        "schema": "rea-full-scope-v1",
        "product": "Synthetic product",
        "as_of": "2026-10-28",
        "objective": "All auditable components",
        "discovery_closed": False, "reconstruction_complete": False,
        "semantic_equivalence_verified": False, "windows7_sp1_x86_verified": False,
        "windows7_sp1_x64_verified": False,
        "source_archive": {"name": "fixture.zip", "sha256": hashlib.sha256(b"").hexdigest()},
        "components": [
            {"id": "MAIN", "kind": "observed_pe", "origin": "archive_member",
             "path": "bin/app.exe", "size_bytes": 200,
             "sha256": hashlib.sha256(b"fixture").hexdigest(),
             "architecture": "x86", "semantics_status": "partial",
             "behavior_verified": False,
             "executable_sections": [{"name": ".text", "start_rva": "0x1000", "raw_size": 100}],
             "decoded_intervals": [
                 {"start_rva": "0x1000", "end_rva_exclusive": "0x1010",
                  "evidence": "docs/coverage/proof.md"}]},
            {"id": "DRIVER", "kind": "filename_reference", "origin": "string_only",
             "path": "unknown.sys", "size_bytes": None, "sha256": None,
             "semantics_status": "unmeasured", "behavior_verified": False,
             "executable_sections": [], "decoded_intervals": []},
        ],
        "unknowns": ["Driver not found"], "work_queue": [],
    }


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.data = fixture(self.root)

    def test_partial_coverage_is_not_global(self):
        out = measure(self.data, self.root)
        self.assertEqual(out["known_pes"], 1)
        self.assertEqual(out["measured_executable_bytes"], 100)
        self.assertEqual(out["locally_decoded_bytes"], 16)
        self.assertEqual(out["measured_modules_local_percent"], 16.0)
        self.assertIsNone(out["global_reverse_engineering_percent"])
        self.assertFalse(out["full_coverage_certified"])

    def test_unknown_denominator_stays_null(self):
        comp = copy.deepcopy(self.data["components"][0])
        comp["id"] = "NESTED"
        comp["path"] = "bin/nested.exe"
        comp["sha256"] = hashlib.sha256(b"nested").hexdigest()
        comp["executable_sections"] = []
        comp["decoded_intervals"] = []
        comp["semantics_status"] = "unmeasured"
        self.data["components"].append(comp)
        out = measure(self.data, self.root)
        self.assertEqual(out["unknown_executable_denominators"], 1)
        self.assertIsNone(out["modules"][1]["decoded_percent"])

    def test_reject_overlap(self):
        self.data["components"][0]["decoded_intervals"].append({
            "start_rva": "0x1008", "end_rva_exclusive": "0x1020",
            "evidence": "docs/coverage/proof.md"})
        with self.assertRaisesRegex(CoverageError, "Overlapping"):
            measure(self.data, self.root)

    def test_reject_outside_section(self):
        self.data["components"][0]["decoded_intervals"][0]["end_rva_exclusive"] = "0x2000"
        with self.assertRaisesRegex(CoverageError, "outside"):
            measure(self.data, self.root)

    def test_reject_missing_evidence(self):
        self.data["components"][0]["decoded_intervals"][0]["evidence"] = "docs/missing.md"
        with self.assertRaisesRegex(CoverageError, "Missing"):
            measure(self.data, self.root)

    def test_reject_duplicate_component(self):
        self.data["components"].append(copy.deepcopy(self.data["components"][0]))
        with self.assertRaisesRegex(CoverageError, "duplicate"):
            measure(self.data, self.root)

    def test_filename_reference_cannot_claim_hash(self):
        self.data["components"][1]["sha256"] = "a" * 64
        with self.assertRaisesRegex(CoverageError, "not a recovered"):
            validate(self.data, self.root)

    def test_no_false_certificate_even_if_bytes_complete(self):
        item = self.data["components"][0]
        item["decoded_intervals"][0]["end_rva_exclusive"] = "0x1064"
        item["semantics_status"] = "verified"
        item["behavior_verified"] = True
        for flag in ("discovery_closed", "reconstruction_complete",
                     "semantic_equivalence_verified", "windows7_sp1_x86_verified",
                     "windows7_sp1_x64_verified"):
            self.data[flag] = True
        self.assertFalse(measure(self.data, self.root)["full_coverage_certified"])

    def test_union_and_invalid_rva(self):
        self.assertEqual(union_size([(10, 20), (21, 30)]), 19)
        with self.assertRaises(CoverageError):
            union_size([(10, 20), (15, 22)])

    def test_archive_hash_guard(self):
        path = self.root / "fixture.zip"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("bin/app.exe", b"x" * 200)
        self.data["source_archive"]["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaisesRegex(CoverageError, "PE hash mismatch"):
            verify_archive(path, self.data)

    def test_document_deterministic(self):
        r = measure(self.data, self.root)
        self.assertEqual(render(self.data, r), render(self.data, r))
        self.assertIn("indeterminado", render(self.data, r))

    def test_identified_translation_is_not_executable_coverage(self):
        self.data["identified_data_resources"] = [{
            "id": "TRANSLATION", "format": "tsilang_translation_data",
            "path": "bin/locale.sib", "sha256": hashlib.sha256(b"data").hexdigest(),
            "size_bytes": 50, "records_parsed": False,
        }]
        report = measure(self.data, self.root)
        self.assertEqual(report["identified_data_resource_count"], 1)
        self.assertEqual(report["measured_executable_bytes"], 100)
        self.assertFalse(report["full_coverage_certified"])
        self.assertIn("TRANSLATION", render(self.data, report))

    def test_bad_translation_hash_fails_closed(self):
        self.data["identified_data_resources"] = [{
            "id": "TRANSLATION", "format": "tsilang_translation_data",
            "path": "bin/locale.sib", "sha256": "bad", "size_bytes": 50,
            "records_parsed": False,
        }]
        with self.assertRaisesRegex(CoverageError, "SHA256"):
            validate(self.data, self.root)

    def test_upx_raw_bytes_do_not_inflate_decoded_coverage(self):
        self.data["components"][0]["decoded_intervals"] = []
        self.data["components"][0]["executable_sections"] = []
        self.data["components"][0]["semantics_status"] = "unmeasured"
        self.data["components"][0]["packed_surface"] = {
            "upx1_raw_bytes": 50,
            "upx0_virtual_bytes": 150,
            "upx1_raw_sha256": hashlib.sha256(b"stub").hexdigest(),
            "unpacked_code_recovered": False,
            "evidence": "docs/coverage/proof.md",
        }
        report = measure(self.data, self.root)
        self.assertEqual(report["packed_on_disk_executable_bytes_not_decoded"], 50)
        self.assertEqual(report["locally_decoded_bytes"], 0)
        self.assertEqual(report["unknown_executable_denominators"], 1)
        self.assertFalse(report["full_coverage_certified"])

    def test_reject_upx_raw_claimed_as_unpacked(self):
        comp = self.data["components"][0]
        comp["executable_sections"] = []
        comp["decoded_intervals"] = []
        comp["semantics_status"] = "unmeasured"
        comp["packed_surface"] = {
            "upx1_raw_bytes": 100, "upx0_virtual_bytes": 150,
            "upx1_raw_sha256": hashlib.sha256(b"stub").hexdigest(),
            "unpacked_code_recovered": True, "evidence": "docs/coverage/proof.md",
        }
        with self.assertRaisesRegex(CoverageError, "not proof"):
            measure(self.data, self.root)

    def test_reject_packed_and_decoded_overlap_of_denominators(self):
        comp = self.data["components"][0]
        comp["packed_surface"] = {
            "upx1_raw_bytes": 100, "upx0_virtual_bytes": 150,
            "upx1_raw_sha256": hashlib.sha256(b"stub").hexdigest(),
            "unpacked_code_recovered": False, "evidence": "docs/coverage/proof.md",
        }
        with self.assertRaisesRegex(CoverageError, "decoded intervals"):
            measure(self.data, self.root)

    def test_reconcile_accepts_well_formed_fixture(self):
        result = reconcile(self.data)
        self.assertEqual(result["component_count"], 2)
        self.assertEqual(result["unique_paths"], 2)

    def test_reconcile_rejects_duplicate_path_across_different_ids(self):
        dup = copy.deepcopy(self.data["components"][0])
        dup["id"] = "DUPLICATE_PATH"
        dup["sha256"] = hashlib.sha256(b"other-bytes").hexdigest()
        self.data["components"].append(dup)
        with self.assertRaisesRegex(CoverageError, "Duplicate artifact path"):
            reconcile(self.data)

    def test_reconcile_rejects_duplicate_sha256_across_different_ids(self):
        dup = copy.deepcopy(self.data["components"][0])
        dup["id"] = "DUPLICATE_HASH"
        dup["path"] = "bin/renamed.exe"
        self.data["components"].append(dup)
        with self.assertRaisesRegex(CoverageError, "Duplicate artifact sha256"):
            reconcile(self.data)

    def test_reconcile_rejects_orphaned_nested_path_without_parent(self):
        self.data["identified_data_resources"] = [{
            "id": "ORPHAN", "format": "tsilang_translation_data",
            "path": "no/such/parent.exe::BINARY/4105",
            "sha256": hashlib.sha256(b"orphan").hexdigest(),
            "size_bytes": 10, "records_parsed": False,
        }]
        with self.assertRaisesRegex(CoverageError, "Orphaned nested path"):
            reconcile(self.data)

    def test_reconcile_accepts_nested_path_with_listed_parent(self):
        self.data["identified_data_resources"] = [{
            "id": "CHILD_DATA", "format": "tsilang_translation_data",
            "path": "bin/app.exe::BINARY/4105",
            "sha256": hashlib.sha256(b"child").hexdigest(),
            "size_bytes": 10, "records_parsed": False,
        }]
        result = reconcile(self.data)
        self.assertEqual(result["identified_data_resource_count"], 1)

    def test_reconcile_runs_automatically_inside_validate(self):
        dup = copy.deepcopy(self.data["components"][0])
        dup["id"] = "DUPLICATE_PATH"
        dup["sha256"] = hashlib.sha256(b"other-bytes").hexdigest()
        self.data["components"].append(dup)
        with self.assertRaisesRegex(CoverageError, "Duplicate artifact path"):
            validate(self.data, self.root)

    def test_repository_scope_is_consistent(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        manifest = json.loads((root / "docs/coverage/scope.json").read_text(encoding="utf-8"))
        generated = render(manifest, measure(manifest, root))
        self.assertEqual(generated,
                         (root / "docs/coverage/STATUS.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
