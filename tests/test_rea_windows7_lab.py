"""Windows 7 SP1 lab-validation gate tests; synthetic fixtures only.

No real Windows 7 VM is run here. These tests only check that the schema
and the five hard gates from tools/rea_windows7_lab.py behave correctly
against synthetic data.
"""
import copy
import unittest

from tools.rea_windows7_lab import (
    CHECK_NAMES, LabError, assess, prerequisites_met,
    record_frozen_thawed_transition, render, validate_checklist,
    validate_lab_manifest, validate_vm_manifest,
)


def not_tested_checklist():
    return {name: {"status": "não testado", "evidence": None} for name in CHECK_NAMES}


def ready_vm(arch):
    return {
        "vm_id": "synthetic-" + arch,
        "architecture": arch,
        "os_build": "Windows 7 SP1 build 7601 (synthetic)",
        "installed_updates": ["KB4474419"],
        "snapshot_id": "snap-" + arch,
        "snapshot_timestamp": "2026-12-24T10:00:00Z",
        "authorized_operator": "operator-" + arch,
        "independent_reviewer": "reviewer-" + arch,
    }


def unready_vm(arch):
    vm = ready_vm(arch)
    vm["snapshot_id"] = None
    vm["authorized_operator"] = None
    return vm


def executed_checklist(arch, evidence_type="windows7_vm_capture"):
    checklist = {}
    for name in CHECK_NAMES:
        checklist[name] = {
            "status": "aprovado",
            "evidence": {"evidence_type": evidence_type,
                        "reference": "sha256:" + arch + "-" + name},
        }
    return checklist


def valid_manifest():
    return {
        "schema": "rea-windows7-lab-v1",
        "as_of": "2026-12-24",
        "architectures": {
            "x86": {"vm": ready_vm("x86"), "checklist": executed_checklist("x86")},
            "x64": {"vm": ready_vm("x64"), "checklist": executed_checklist("x64")},
        },
    }


class VmManifestTests(unittest.TestCase):
    def test_ready_vm_is_valid_and_meets_prerequisites(self):
        vm = ready_vm("x86")
        validate_vm_manifest(vm)
        self.assertTrue(prerequisites_met(vm))

    def test_missing_snapshot_id_fails_prerequisites(self):
        vm = unready_vm("x86")
        validate_vm_manifest(vm)
        self.assertFalse(prerequisites_met(vm))

    def test_invalid_architecture_rejected(self):
        vm = ready_vm("x86")
        vm["architecture"] = "arm"
        with self.assertRaises(LabError):
            validate_vm_manifest(vm)


class ChecklistGateTests(unittest.TestCase):
    def test_not_tested_checklist_accepted_without_prerequisites(self):
        vm = unready_vm("x86")
        validate_checklist(not_tested_checklist(), vm)

    def test_blocked_status_accepted_without_prerequisites(self):
        vm = unready_vm("x86")
        checklist = {name: {"status": "bloqueado", "evidence": None} for name in CHECK_NAMES}
        validate_checklist(checklist, vm)

    def test_approved_status_without_prerequisites_blocks_everything(self):
        vm = unready_vm("x86")
        checklist = not_tested_checklist()
        checklist["installation"] = {
            "status": "aprovado",
            "evidence": {"evidence_type": "windows7_vm_capture", "reference": "sha256:a"},
        }
        with self.assertRaisesRegex(LabError, "snapshot_id/authorized_operator"):
            validate_checklist(checklist, vm)

    def test_approved_status_with_prerequisites_requires_evidence(self):
        vm = ready_vm("x86")
        checklist = not_tested_checklist()
        checklist["boot"] = {"status": "aprovado", "evidence": None}
        with self.assertRaisesRegex(LabError, "requires an evidence reference"):
            validate_checklist(checklist, vm)

    def test_approved_status_with_prerequisites_and_evidence_accepted(self):
        vm = ready_vm("x86")
        validate_checklist(executed_checklist("x86"), vm)


class FrozenThawedGateTests(unittest.TestCase):
    def base_transition(self, **overrides):
        transition = {
            "architecture": "x86",
            "vm_id": "synthetic-x86",
            "operator": "operator-x86",
            "from_state": "frozen",
            "to_state": "thawed",
            "observed_at": "2026-12-24T11:00:00Z",
            "authorized": True,
            "safe": True,
        }
        transition.update(overrides)
        return transition

    def test_refused_without_authorized_and_safe(self):
        with self.assertRaisesRegex(LabError, "authorized=true and safe=true"):
            record_frozen_thawed_transition(self.base_transition(authorized=False))
        with self.assertRaisesRegex(LabError, "authorized=true and safe=true"):
            record_frozen_thawed_transition(self.base_transition(safe=False))
        with self.assertRaisesRegex(LabError, "authorized=true and safe=true"):
            record_frozen_thawed_transition(self.base_transition(authorized=True, safe=False))

    def test_refused_with_missing_authorization_fields(self):
        transition = self.base_transition()
        del transition["authorized"]
        del transition["safe"]
        with self.assertRaises(LabError):
            record_frozen_thawed_transition(transition)

    def test_accepted_with_authorized_and_safe_true(self):
        result = record_frozen_thawed_transition(self.base_transition())
        self.assertTrue(result["recorded"])
        self.assertEqual(result["from_state"], "frozen")
        self.assertEqual(result["to_state"], "thawed")

    def test_invalid_state_rejected_even_if_authorized_and_safe(self):
        with self.assertRaises(LabError):
            record_frozen_thawed_transition(self.base_transition(to_state="melted"))


class CrossArchitectureEvidenceTests(unittest.TestCase):
    def test_reused_evidence_reference_across_architectures_rejected(self):
        manifest = valid_manifest()
        shared = {"evidence_type": "windows7_vm_capture", "reference": "sha256:shared"}
        manifest["architectures"]["x86"]["checklist"]["boot"]["evidence"] = shared
        manifest["architectures"]["x64"]["checklist"]["boot"]["evidence"] = copy.deepcopy(shared)
        with self.assertRaisesRegex(LabError, "reused across architectures"):
            validate_lab_manifest(manifest)

    def test_distinct_evidence_per_architecture_accepted(self):
        manifest = valid_manifest()
        validate_lab_manifest(manifest)


class CiLinuxEvidenceGateTests(unittest.TestCase):
    def test_ci_linux_python_cannot_back_approved_status(self):
        vm = ready_vm("x86")
        checklist = not_tested_checklist()
        checklist["signature_validation"] = {
            "status": "aprovado",
            "evidence": {"evidence_type": "ci_linux_python", "reference": "ci:run-1"},
        }
        with self.assertRaisesRegex(LabError, "cannot back"):
            validate_checklist(checklist, vm)

    def test_ci_linux_python_cannot_back_failed_status(self):
        vm = ready_vm("x86")
        checklist = not_tested_checklist()
        checklist["signature_validation"] = {
            "status": "reprovado",
            "evidence": {"evidence_type": "ci_linux_python", "reference": "ci:run-2"},
        }
        with self.assertRaisesRegex(LabError, "cannot back"):
            validate_checklist(checklist, vm)

    def test_ci_linux_python_accepted_for_not_tested_status(self):
        vm = ready_vm("x86")
        checklist = not_tested_checklist()
        checklist["signature_validation"] = {
            "status": "não testado",
            "evidence": {"evidence_type": "ci_linux_python", "reference": "ci:run-3"},
        }
        validate_checklist(checklist, vm)


class FullManifestTests(unittest.TestCase):
    def test_valid_synthetic_x86_x64_pair_accepted(self):
        manifest = valid_manifest()
        validate_lab_manifest(manifest)

    def test_assess_reports_prerequisites_and_statuses(self):
        report = assess(valid_manifest())
        self.assertTrue(report["architectures"]["x86"]["prerequisites_met"])
        self.assertTrue(report["architectures"]["x64"]["prerequisites_met"])
        self.assertEqual(report["architectures"]["x86"]["statuses"]["boot"], "aprovado")

    def test_blocked_manifest_without_vm_access_is_valid(self):
        manifest = {
            "schema": "rea-windows7-lab-v1",
            "as_of": "2026-12-24",
            "architectures": {
                "x86": {"vm": unready_vm("x86"), "checklist": {
                    name: {"status": "bloqueado", "evidence": None} for name in CHECK_NAMES}},
                "x64": {"vm": unready_vm("x64"), "checklist": {
                    name: {"status": "bloqueado", "evidence": None} for name in CHECK_NAMES}},
            },
        }
        validate_lab_manifest(manifest)
        report = assess(manifest)
        self.assertFalse(report["architectures"]["x86"]["any_executed"])
        self.assertFalse(report["architectures"]["x64"]["any_executed"])


class RenderDeterminismTests(unittest.TestCase):
    def test_render_is_deterministic(self):
        manifest = valid_manifest()
        report = assess(manifest)
        self.assertEqual(render(manifest, report), render(manifest, report))

    def test_render_mentions_all_check_names_and_architectures(self):
        manifest = valid_manifest()
        report = assess(manifest)
        document = render(manifest, report)
        for name in CHECK_NAMES:
            self.assertIn(name, document)
        self.assertIn("x86", document)
        self.assertIn("x64", document)


if __name__ == "__main__":
    unittest.main()
