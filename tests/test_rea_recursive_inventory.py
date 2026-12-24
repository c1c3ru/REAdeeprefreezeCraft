"""REA-015 inventory tests. Synthetic PE/ZIP data, never commercial bytes."""
import hashlib
import io
import json
import pathlib
import struct
import tempfile
import unittest
import zipfile

from tools.rea_recursive_inventory import (
    CLOSURE_EXTRACTED_CONFIRMED, CLOSURE_MISSING_UNRESOLVED,
    CLOSURE_NAME_REFERENCE_ONLY, CLOSURE_PE_CANDIDATE_UNCONFIRMED,
    InventoryError, analyze_archive, classify, closure_bucket_for,
    evaluate_closure, safe_path, to_markdown,
)
from tests.test_rea_structural import fixture_pe


def make_zip(path, entries):
    with zipfile.ZipFile(path, "w") as out:
        for name, body in entries:
            out.writestr(name, body)
    return path


def pe_with_embedded_pe():
    child = fixture_pe()
    parent = bytearray(fixture_pe())
    parent.extend(b"\0" * 8192)
    # Expand .rsrc raw mapping to include an entire synthetic PE.
    sec = 0x98 + 224 + 40 * 2
    struct.pack_into("<II", parent, sec + 8, 8192, 0x3000)
    struct.pack_into("<I", parent, sec + 16, 8192)
    struct.pack_into("<I", parent, 0xa20 + 4, len(child))
    parent[0xa80:0xa80 + len(child)] = child
    return bytes(parent)


class RecursiveInventoryTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = pathlib.Path(self.folder.name)
        self.archive = self.root / "sample.zip"

    def test_recursive_embedded_pe_and_resources(self):
        make_zip(self.archive, [("bin/parent.exe", pe_with_embedded_pe()),
                                 ("manual.txt", b"example")])
        result = analyze_archive(self.archive)
        self.assertEqual(result["top_level_archive_files"], 2)
        self.assertEqual(result["pe_count"], 2)
        self.assertEqual(result["class_counts"]["observed_pe"], 2)
        self.assertGreaterEqual(result["artifacts_discovered"], 4)
        self.assertFalse(result["scope_closed"])
        self.assertTrue(any("::10" in x["path"] for x in result["artifacts"]))
        json.dumps(result)

    def test_no_extension_required_to_identify_pe(self):
        make_zip(self.archive, [("no_extension", fixture_pe())])
        result = analyze_archive(self.archive)
        self.assertEqual(result["pe_count"], 1)
        self.assertEqual(result["artifacts"][0]["classification"], "observed_pe")

    def test_packer_markers_are_detected_not_unpacking(self):
        value = bytearray(fixture_pe())
        section = 0x98 + 224
        value[section:section + 8] = b"UPX0\0\0\0\0"
        make_zip(self.archive, [("packed.exe", value)])
        result = analyze_archive(self.archive)
        self.assertEqual(result["artifacts"][0]["packer_markers"], ["UPX0"])
        self.assertTrue(any(i["reason"] == "packed_pe_uncompressed_code_unavailable"
                            for i in result["unresolved"]))

    def test_zip_traversal_is_ignored_and_reported(self):
        make_zip(self.archive, [("../escape.exe", fixture_pe()),
                                 ("safe/file.txt", b"ok")])
        result = analyze_archive(self.archive)
        self.assertEqual(result["top_level_archive_files"], 1)
        self.assertEqual(len(result["warnings"]), 1)
        self.assertEqual(result["pe_count"], 0)

    def test_archive_hash_pin_rejects_wrong_sample(self):
        make_zip(self.archive, [("text.txt", b"abc")])
        with self.assertRaisesRegex(InventoryError, "SHA-256"):
            analyze_archive(self.archive, "a" * 64)

    def test_nested_zip_is_parsed_but_not_executed(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as inner:
            inner.writestr("app.bin", fixture_pe())
        make_zip(self.archive, [("inner.pkg", stream.getvalue())])
        result = analyze_archive(self.archive)
        self.assertEqual(result["pe_count"], 1)
        self.assertEqual(result["top_level_archive_files"], 1)

    def test_zip_bomb_declared_oversize_rejected(self):
        make_zip(self.archive, [("too-large.bin", b"x" * 128)])
        with zipfile.ZipFile(self.archive) as source:
            self.assertEqual(len(source.infolist()), 1)
        # Verify size limiting via patched module limit, not a large fixture.
        from unittest import mock
        with mock.patch("tools.rea_recursive_inventory.MAX_PE", 64):
            with self.assertRaisesRegex(InventoryError, "maximum size"):
                analyze_archive(self.archive)

    def test_malformed_pe_candidate_is_not_confirmed(self):
        make_zip(self.archive, [("bad.exe", b"MZ" + b"\0" * 20)])
        result = analyze_archive(self.archive)
        self.assertEqual(result["pe_count"], 0)
        self.assertEqual(result["artifacts"][0]["classification"], "invalid_pe_candidate")
        self.assertIn("pe_parse_failed", [x["reason"] for x in result["unresolved"]])

    def test_no_driver_confusion_between_strings_and_sys(self):
        raw = fixture_pe() + b"DeepFrz.sys"
        make_zip(self.archive, [("loader.exe", raw)])
        result = analyze_archive(self.archive)
        self.assertEqual(result["confirmed_driver_pe_paths"], [])
        self.assertEqual(result["artifacts"][0]["driver_filename_references"], ["DeepFrz.sys"])

    def test_supported_data_signatures(self):
        self.assertEqual(classify(b"SIB file hello", "item"), "sib_container_unknown")
        self.assertEqual(classify(b"\x89PNG\r\n\x1a\nhi", "pic"), "png_image")
        self.assertEqual(classify(b"TPF0header", "item"), "delphi_form_data")
        self.assertTrue(safe_path("safe/path.exe"))
        self.assertFalse(safe_path("../unsafe.exe"))
        self.assertFalse(safe_path("/absolute.exe"))

    def test_report_is_deterministic(self):
        make_zip(self.archive, [("bin/sample.exe", fixture_pe())])
        a = analyze_archive(self.archive)
        b = analyze_archive(self.archive)
        self.assertEqual(a, b)
        self.assertIn("REA-015", to_markdown(a))

    def test_exact_tsilang_header_is_data_not_unknown_executable(self):
        payload = (b"SIB file: TsiLang binary translation data\x00"
                   b"Form\x00PORTUGUESE\x00JAPANESE\x00")
        make_zip(self.archive, [("locale.dat", payload)])
        report = analyze_archive(self.archive)
        item = report["artifacts"][0]
        self.assertEqual(item["classification"], "tsilang_translation_data")
        self.assertFalse(item["format_evidence"]["records_parsed"])
        self.assertIn("PORTUGUESE", item["format_evidence"]["recognized_language_labels"])
        self.assertEqual(report["pe_count"], 0)
        self.assertEqual(report["unresolved"], [])

    def test_sib_prefix_is_insufficient_for_format_identification(self):
        make_zip(self.archive, [("maybe.sib", b"SIB file: unknown scheme")])
        report = analyze_archive(self.archive)
        self.assertEqual(report["artifacts"][0]["classification"], "sib_container_unknown")
        self.assertEqual(report["unresolved"][0]["reason"], "unknown_container_or_data_format")

    def test_upx_markers_do_not_claim_unpacked_code(self):
        value = bytearray(fixture_pe())
        section = 0x98 + 224
        value[section:section + 8] = b"UPX0\x00\x00\x00\x00"
        make_zip(self.archive, [("packed.exe", bytes(value))])
        report = analyze_archive(self.archive)
        meta = report["artifacts"][0]["packed_layout"]
        self.assertFalse(meta["unpacked_code_recovered"])
        self.assertEqual(meta["upx1_raw_bytes"], 0)

    def test_root_repository_tool_exists(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        self.assertTrue((root / "tools/rea_recursive_inventory.py").is_file())

    def test_nested_zip_depth_cap_fails_closed(self):
        from unittest import mock
        innermost = io.BytesIO()
        with zipfile.ZipFile(innermost, "w") as inner:
            inner.writestr("leaf.bin", b"x")
        wrapped = innermost.getvalue()
        for _ in range(3):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as layer:
                layer.writestr("layer.zip", wrapped)
            wrapped = buf.getvalue()
        make_zip(self.archive, [("onion.zip", wrapped)])
        with mock.patch("tools.rea_recursive_inventory.MAX_DEPTH", 1):
            with self.assertRaisesRegex(InventoryError, "depth"):
                analyze_archive(self.archive)

    def test_closure_bucket_four_categories_cover_known_classifications(self):
        self.assertEqual(closure_bucket_for("observed_pe"), CLOSURE_EXTRACTED_CONFIRMED)
        self.assertEqual(closure_bucket_for("tsilang_translation_data"),
                         CLOSURE_EXTRACTED_CONFIRMED)
        self.assertEqual(closure_bucket_for("invalid_pe_candidate"),
                         CLOSURE_PE_CANDIDATE_UNCONFIRMED)
        self.assertEqual(closure_bucket_for("unclassified_data"), CLOSURE_MISSING_UNRESOLVED)
        self.assertEqual(closure_bucket_for("sib_container_unknown"), CLOSURE_MISSING_UNRESOLVED)
        # Fail closed: an unrecognized classification is never silently resolved.
        self.assertEqual(closure_bucket_for("never_seen_before"), CLOSURE_MISSING_UNRESOLVED)

    def test_driver_without_any_trace_is_missing_unresolved(self):
        make_zip(self.archive, [("clean.exe", fixture_pe())])
        report = analyze_archive(self.archive)
        buckets = {d["name"]: d["closure_bucket"] for d in report["driver_components"]}
        self.assertEqual(buckets["DeepFrz.sys"], CLOSURE_MISSING_UNRESOLVED)
        self.assertFalse(report["scope_closed"])
        self.assertTrue(any("driver:DeepFrz.sys" in item
                            for item in report["closure"]["open_items"]))

    def test_driver_named_only_is_name_reference_only_not_confirmed(self):
        raw = fixture_pe() + b"DeepFrz.sys"
        make_zip(self.archive, [("loader.exe", raw)])
        report = analyze_archive(self.archive)
        buckets = {d["name"]: d["closure_bucket"] for d in report["driver_components"]}
        self.assertEqual(buckets["DeepFrz.sys"], CLOSURE_NAME_REFERENCE_ONLY)
        self.assertFalse(report["scope_closed"])

    def test_unclassified_data_blocks_closure(self):
        make_zip(self.archive, [("mystery.bin", b"\x01\x02\x03unidentified")])
        report = analyze_archive(self.archive)
        item = report["artifacts"][0]
        self.assertEqual(item["classification"], "unclassified_data")
        self.assertEqual(item["closure_bucket"], CLOSURE_MISSING_UNRESOLVED)
        self.assertFalse(report["scope_closed"])
        label = self.archive.name + "::mystery.bin"
        self.assertIn("unresolved:" + label + ":unknown_container_or_data_format",
                      report["closure"]["open_items"])
        self.assertIn("Open because:", report["scope_reason"])

    def test_confirmed_driver_pe_moves_its_bucket_but_leftover_debris_stays_open(self):
        # fixture_pe() carries one unmatched 'TEST' resource leaf (classified
        # unclassified_data), so this checks that confirming all four driver
        # names still leaves the scope open because of that unrelated debris
        # -- the closure gate must not be fooled by partial confirmation.
        driver_names = ("DeepFrz.sys", "DeepFrzx64.sys", "FarSpace.sys", "FarSpaceX64.sys")
        make_zip(self.archive, [(name, fixture_pe()) for name in driver_names])
        report = analyze_archive(self.archive)
        self.assertTrue(all(d["closure_bucket"] == CLOSURE_EXTRACTED_CONFIRMED
                            for d in report["driver_components"]))
        self.assertFalse(report["scope_closed"])
        self.assertFalse(any(item.startswith("driver:")
                             for item in report["closure"]["open_items"]))
        # Each driver PE's lone unmatched resource leaf contributes both an
        # artifact-bucket entry and a parallel unresolved-list entry.
        self.assertEqual(len(report["closure"]["open_items"]), 2 * len(driver_names))
        self.assertIn("Inventário **aberto**", to_markdown(report))

    def test_evaluate_closure_names_every_open_item(self):
        artifacts = [{"path": "a.bin", "closure_bucket": CLOSURE_MISSING_UNRESOLVED}]
        drivers = [{"name": "DeepFrz.sys", "closure_bucket": CLOSURE_NAME_REFERENCE_ONLY}]
        unresolved = [{"path": "a.bin", "reason": "unknown_container_or_data_format"}]
        result = evaluate_closure(artifacts, drivers, unresolved)
        self.assertFalse(result["closed"])
        self.assertIn("artifact:a.bin:missing_unresolved", result["open_items"])
        self.assertIn("driver:DeepFrz.sys:name_reference_only", result["open_items"])
        self.assertIn("unresolved:a.bin:unknown_container_or_data_format",
                      result["open_items"])

    def test_evaluate_closure_empty_input_is_closed(self):
        self.assertEqual(evaluate_closure([], [], []), {"closed": True, "open_items": []})

    def test_markdown_renders_closed_verdict_when_nothing_is_open(self):
        report = {
            "archive_sha256": "0" * 64, "top_level_archive_files": 0,
            "artifacts_discovered": 0, "pe_count": 0,
            "confirmed_driver_pe_paths": [], "scope_closed": True,
            "artifacts": [], "closure_bucket_counts": {},
            "driver_components": [{"name": "DeepFrz.sys",
                                   "closure_bucket": CLOSURE_EXTRACTED_CONFIRMED}],
            "unresolved": [], "closure": {"closed": True, "open_items": []},
            "scope_reason": "No unclassified artifact, unconfirmed PE candidate, or "
                             "unresolved driver reference remains in this scan.",
        }
        rendered = to_markdown(report)
        self.assertIn("Inventário **fechado**", rendered)
        self.assertIn("Inventário integral fechado: **sim**", rendered)


if __name__ == "__main__":
    unittest.main()
