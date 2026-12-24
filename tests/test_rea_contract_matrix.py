"""Contract matrix tests; synthetic fixtures only."""
import copy
import pathlib
import tempfile
import unittest

from tools.rea_contract_matrix import ContractError, render, validate


def fixture(root):
    evidence = root / "docs" / "analyses" / "proof.md"
    evidence.parent.mkdir(parents=True)
    evidence.write_text("line 1\nline 2\nline 3\nline 4\nline 5\n", encoding="utf-8")
    adjacent = root / "docs" / "coverage" / "adjacent.md"
    adjacent.parent.mkdir(parents=True)
    adjacent.write_text("adjacent evidence\n", encoding="utf-8")

    def routine(rid, start, end):
        return {
            "id": rid, "va_start": start, "va_end": end,
            "description": "Synthetic routine " + rid,
            "preconditions": [
                {"statement": "Precondition", "evidence": "docs/analyses/proof.md#L1"}],
            "inputs": [
                {"statement": "Input", "evidence": "docs/analyses/proof.md#L2"}],
            "outputs": [
                {"statement": "Output", "evidence": "docs/analyses/proof.md#L3"}],
            "memory_state_effects": [
                {"statement": "Effect", "evidence": "docs/analyses/proof.md#L4"}],
            "scenarios": [
                {"id": rid + "-POS", "category": "positive",
                 "description": "Positive case", "status": "observed_static",
                 "requires_windows7_lab": False,
                 "evidence": ["docs/analyses/proof.md#L1"]},
                {"id": rid + "-NEG", "category": "negative",
                 "description": "Negative case", "status": "observed_static",
                 "requires_windows7_lab": False,
                 "evidence": ["docs/analyses/proof.md#L2"]},
                {"id": rid + "-FAIL", "category": "failure_state",
                 "description": "Failure case", "status": "observed_static",
                 "requires_windows7_lab": False,
                 "evidence": ["docs/analyses/proof.md#L3-L4"]},
                {"id": rid + "-WIN7", "category": "windows7_lab",
                 "description": "Lab case", "status": "blocked",
                 "requires_windows7_lab": True,
                 "blocked_reason": "Lab not executed",
                 "evidence": ["docs/analyses/proof.md#L5"]},
            ],
        }

    return {
        "schema": "rea-contract-matrix-v1",
        "as_of": "2026-12-24",
        "objective": "Synthetic contract matrix for tests",
        "source_sample": {"name": "synthetic.exe",
                          "sha256": "a" * 64},
        "routines": [
            routine("CALLER_LOOP", "0x00438AC0", "0x00438B48"),
            routine("HELPER_ATTEMPT", "0x00438B48", "0x00438C41"),
        ],
        "validation_status": "not_yet_validated",
        "independent_validation_evidence": [],
        "out_of_scope_adjacent_evidence": [
            {"path": "docs/coverage/adjacent.md", "reason": "Different code region"}],
        "clean_room_notes": {
            "statement": "No proprietary code or bypass mechanisms.",
            "forbids_proprietary_code": True,
            "forbids_bypass_mechanisms": True,
        },
        "unknowns": ["Synthetic unknown"],
    }


class ContractMatrixTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.data = fixture(self.root)

    def test_valid_manifest_round_trips(self):
        validate(self.data, self.root)
        doc = render(self.data)
        self.assertIn("CALLER_LOOP", doc)
        self.assertIn("HELPER_ATTEMPT", doc)
        self.assertIn("AINDA NÃO VALIDADO", doc)

    def test_document_deterministic(self):
        self.assertEqual(render(self.data), render(self.data))

    def test_reject_unknown_schema(self):
        self.data["schema"] = "other"
        with self.assertRaisesRegex(ContractError, "schema"):
            validate(self.data, self.root)

    def test_reject_missing_citation_field(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = None
        with self.assertRaisesRegex(ContractError, "Citation must be a string"):
            validate(self.data, self.root)

    def test_reject_garbled_citation(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = "not-a-citation"
        with self.assertRaisesRegex(ContractError, "Malformed evidence citation"):
            validate(self.data, self.root)

    def test_reject_citation_missing_file(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = "docs/analyses/missing.md#L1"
        with self.assertRaisesRegex(ContractError, "missing or unsafe"):
            validate(self.data, self.root)

    def test_reject_out_of_range_line(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = "docs/analyses/proof.md#L99"
        with self.assertRaisesRegex(ContractError, "out of range"):
            validate(self.data, self.root)

    def test_reject_out_of_range_line_in_range_citation(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = "docs/analyses/proof.md#L1-L99"
        with self.assertRaisesRegex(ContractError, "out of range"):
            validate(self.data, self.root)

    def test_reject_duplicate_routine_id(self):
        self.data["routines"][1]["id"] = "CALLER_LOOP"
        with self.assertRaisesRegex(ContractError, "duplicate routine id"):
            validate(self.data, self.root)

    def test_reject_duplicate_scenario_id(self):
        self.data["routines"][1]["scenarios"][0]["id"] = "CALLER_LOOP-POS"
        with self.assertRaisesRegex(ContractError, "duplicate scenario id"):
            validate(self.data, self.root)

    def test_reject_missing_scenario_category(self):
        self.data["routines"][0]["scenarios"] = self.data["routines"][0]["scenarios"][:3]
        with self.assertRaisesRegex(ContractError, "missing scenario categories"):
            validate(self.data, self.root)

    def test_reject_lab_scenario_marked_observed_static(self):
        self.data["routines"][0]["scenarios"][3]["status"] = "observed_static"
        with self.assertRaisesRegex(ContractError, "cannot be observed_static"):
            validate(self.data, self.root)

    def test_reject_lab_scenario_missing_blocked_reason(self):
        del self.data["routines"][0]["scenarios"][3]["blocked_reason"]
        with self.assertRaisesRegex(ContractError, "missing blocked_reason"):
            validate(self.data, self.root)

    def test_reject_requires_lab_flag_without_category(self):
        self.data["routines"][0]["scenarios"][0]["requires_windows7_lab"] = True
        self.data["routines"][0]["scenarios"][0]["status"] = "observed_static"
        with self.assertRaisesRegex(ContractError, "cannot be observed_static"):
            validate(self.data, self.root)

    def test_reject_non_lab_scenario_not_observed_static(self):
        self.data["routines"][0]["scenarios"][0]["status"] = "pending"
        with self.assertRaisesRegex(ContractError, "must be observed_static"):
            validate(self.data, self.root)

    def test_reject_va_end_not_after_start(self):
        self.data["routines"][0]["va_end"] = self.data["routines"][0]["va_start"]
        with self.assertRaisesRegex(ContractError, "va_end must exceed"):
            validate(self.data, self.root)

    def test_equivalent_status_requires_independent_evidence(self):
        self.data["validation_status"] = "equivalent"
        with self.assertRaisesRegex(ContractError, "independent_validation_evidence"):
            validate(self.data, self.root)

    def test_compatible_status_requires_independent_evidence(self):
        self.data["validation_status"] = "compatible"
        self.data["independent_validation_evidence"] = []
        with self.assertRaisesRegex(ContractError, "independent_validation_evidence"):
            validate(self.data, self.root)

    def test_equivalent_status_accepted_with_real_independent_evidence(self):
        self.data["validation_status"] = "equivalent"
        self.data["independent_validation_evidence"] = [
            {"path": "docs/coverage/adjacent.md", "description": "Real receipt"}]
        validate(self.data, self.root)

    def test_reject_independent_evidence_missing_file(self):
        self.data["validation_status"] = "equivalent"
        self.data["independent_validation_evidence"] = [
            {"path": "docs/coverage/missing.md", "description": "Fabricated"}]
        with self.assertRaisesRegex(ContractError, "missing or unsafe"):
            validate(self.data, self.root)

    def test_reject_missing_out_of_scope_block(self):
        self.data["out_of_scope_adjacent_evidence"] = []
        with self.assertRaisesRegex(ContractError, "out_of_scope_adjacent_evidence"):
            validate(self.data, self.root)

    def test_reject_clean_room_notes_without_prohibitions(self):
        self.data["clean_room_notes"]["forbids_bypass_mechanisms"] = False
        with self.assertRaisesRegex(ContractError, "bypass/evasion"):
            validate(self.data, self.root)

    def test_reject_missing_unknowns(self):
        self.data["unknowns"] = []
        with self.assertRaisesRegex(ContractError, "unknowns"):
            validate(self.data, self.root)

    def test_path_traversal_rejected(self):
        self.data["routines"][0]["preconditions"][0]["evidence"] = (
            "docs/../../../etc/passwd.md#L1")
        with self.assertRaisesRegex(ContractError, "Invalid evidence path|Malformed"):
            validate(self.data, self.root)

    def test_repository_manifest_matches_rendered_document(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        import json
        manifest = json.loads(
            (root / "docs/contracts/rea012_contract_matrix.json").read_text(encoding="utf-8"))
        validate(manifest, root)
        generated = render(manifest)
        self.assertEqual(
            generated,
            (root / "docs/analyses/REA012_CONTRACT_MATRIX.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
