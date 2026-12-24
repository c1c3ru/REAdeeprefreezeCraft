#!/usr/bin/env python3
"""REA-010/REA-011: enforceable schema for Windows 7 SP1 x86/x64 lab validation.

This module does NOT run a Windows 7 VM and does NOT simulate one. It only
validates and renders a manifest that a human with licensed lab access fills
in. Until that happens, REA-010/REA-011 stay "blocked" in docs/progress/
tasks.json; this tool makes the five lab-discipline rules from
docs/WINDOWS7_LAB.md and docs/WINDOWS7_VALIDATION_RECORD.md machine-checked
instead of prose-only:

  1. VM preparation needs a documented snapshot and an authorized operator
     before any checklist entry may leave "não testado"/"bloqueado".
  2. Signature validation, installation, boot, removal and failure handling
     are each tracked with a restricted status vocabulary and, once marked
     executed, a traceable evidence reference.
  3. Frozen/Thawed state transitions are only ever recorded when the input
     explicitly carries authorized=true and safe=true; otherwise this code
     refuses outright.
  4. Evidence is never reused across x86 and x64 — the same reference
     cannot back a claim under both architectures.
  5. CI/Python-on-Linux evidence ("ci_linux_python") can never back an
     "aprovado"/"reprovado" Windows/driver-compatibility claim; it may only
     ever support "não testado"/"bloqueado".

Python 3.8+ stdlib. No lab execution, no fabricated hashes or signatures.
"""
import argparse
import json
import pathlib
import re
import sys

ARCHITECTURES = ("x86", "x64")
STATUSES = ("aprovado", "reprovado", "bloqueado", "não testado")
NOT_EXECUTED_STATUSES = ("bloqueado", "não testado")
WINDOWS_ASSERTING_STATUSES = ("aprovado", "reprovado")
CHECK_NAMES = ("signature_validation", "installation", "boot", "removal",
               "failure_handling")
EVIDENCE_TYPES = ("ci_linux_python", "windows7_vm_capture", "static_analysis")
FROZEN_THAWED_STATES = ("frozen", "thawed")
REQUIRED_VM_STRING_FIELDS = ("vm_id", "os_build")
OPTIONAL_VM_STRING_FIELDS = ("snapshot_id", "snapshot_timestamp",
                             "authorized_operator", "independent_reviewer")


class LabError(ValueError):
    pass


def validate_vm_manifest(vm):
    """Requirement 1: VM-prep manifest. snapshot_id/authorized_operator may
    be absent here (a VM can be described before it is ready); callers must
    use prerequisites_met() to gate checklist statuses on their presence.
    """
    if not isinstance(vm, dict):
        raise LabError("VM manifest must be an object")
    if vm.get("architecture") not in ARCHITECTURES:
        raise LabError("Invalid or missing VM architecture")
    for field in REQUIRED_VM_STRING_FIELDS:
        if not isinstance(vm.get(field), str) or not vm[field].strip():
            raise LabError("Missing VM field: " + field)
    updates = vm.get("installed_updates")
    if not isinstance(updates, list) or not all(
            isinstance(u, str) and u.strip() for u in updates):
        raise LabError("installed_updates must be a list of strings")
    for field in OPTIONAL_VM_STRING_FIELDS:
        value = vm.get(field)
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise LabError("Invalid %s (must be a non-empty string or absent)" % field)
    return vm


def prerequisites_met(vm):
    return bool(vm.get("snapshot_id")) and bool(vm.get("authorized_operator"))


def validate_evidence(evidence, check_name, status):
    """Requirements 2 and 5: evidence vocabulary and the CI/Linux gate."""
    if evidence is None:
        if status not in NOT_EXECUTED_STATUSES:
            raise LabError(
                "Status '%s' for %s requires an evidence reference" % (status, check_name))
        return None
    if not isinstance(evidence, dict):
        raise LabError("Evidence must be an object: " + check_name)
    evidence_type = evidence.get("evidence_type")
    if evidence_type not in EVIDENCE_TYPES:
        raise LabError("Invalid evidence_type for " + check_name)
    reference = evidence.get("reference")
    if not isinstance(reference, str) or not reference.strip():
        raise LabError("Evidence reference missing for " + check_name)
    if status in WINDOWS_ASSERTING_STATUSES and evidence_type == "ci_linux_python":
        raise LabError(
            "CI/Linux-Python evidence cannot back a Windows/driver-compatibility "
            "'%s' claim: %s" % (status, check_name))
    return evidence


def validate_checklist(checklist, vm):
    """Requirement 1 (gate) + requirement 2 (vocabulary/evidence)."""
    if not isinstance(checklist, dict) or set(checklist) != set(CHECK_NAMES):
        raise LabError("Checklist must cover exactly: " + ", ".join(CHECK_NAMES))
    ready = prerequisites_met(vm)
    evidences = {}
    for name in CHECK_NAMES:
        entry = checklist[name]
        if not isinstance(entry, dict):
            raise LabError("Checklist entry must be an object: " + name)
        status = entry.get("status")
        if status not in STATUSES:
            raise LabError("Invalid checklist status: " + name)
        if not ready and status not in NOT_EXECUTED_STATUSES:
            raise LabError(
                "Missing snapshot_id/authorized_operator: %s cannot be marked '%s'" %
                (name, status))
        evidences[name] = validate_evidence(entry.get("evidence"), name, status)
    return evidences


def reject_cross_architecture_evidence_reuse(evidence_by_arch):
    """Requirement 4, mirroring tools.rea_coverage.reconcile()'s duplicate
    detection: the same evidence reference cannot back a claim under both
    architectures."""
    seen = {}
    for arch, checks in evidence_by_arch.items():
        for name, evidence in checks.items():
            if evidence is None:
                continue
            reference = evidence["reference"]
            if reference in seen and seen[reference][0] != arch:
                raise LabError(
                    "Evidence reused across architectures (%s vs %s): %s" %
                    (seen[reference][0], arch, reference))
            seen.setdefault(reference, (arch, name))
    return seen


def validate_lab_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.get("schema") != "rea-windows7-lab-v1":
        raise LabError("Unknown Windows 7 lab manifest schema")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(manifest.get("as_of", ""))):
        raise LabError("Invalid as_of date")
    architectures = manifest.get("architectures")
    if not isinstance(architectures, dict) or set(architectures) != set(ARCHITECTURES):
        raise LabError("Manifest must cover exactly x86 and x64")
    evidence_by_arch = {}
    for arch in ARCHITECTURES:
        entry = architectures[arch]
        if not isinstance(entry, dict):
            raise LabError("Architecture entry must be an object: " + arch)
        vm = validate_vm_manifest(entry.get("vm"))
        if vm["architecture"] != arch:
            raise LabError("VM architecture mismatch: " + arch)
        evidence_by_arch[arch] = validate_checklist(entry.get("checklist"), vm)
    reject_cross_architecture_evidence_reuse(evidence_by_arch)
    return manifest


def record_frozen_thawed_transition(transition):
    """Requirement 3: refuses to record unless authorized AND safe are
    explicitly true. This is the hard gate, not a policy sentence."""
    if not isinstance(transition, dict):
        raise LabError("Frozen/Thawed transition must be an object")
    if transition.get("authorized") is not True or transition.get("safe") is not True:
        raise LabError(
            "Frozen/Thawed transition refused: requires explicit "
            "authorized=true and safe=true")
    if transition.get("architecture") not in ARCHITECTURES:
        raise LabError("Invalid architecture for Frozen/Thawed transition")
    for field in ("from_state", "to_state"):
        if transition.get(field) not in FROZEN_THAWED_STATES:
            raise LabError("Invalid Frozen/Thawed state: " + field)
    for field in ("vm_id", "operator", "observed_at"):
        if not isinstance(transition.get(field), str) or not transition[field].strip():
            raise LabError("Missing field for recorded transition: " + field)
    return dict(transition, recorded=True)


def assess(manifest):
    validate_lab_manifest(manifest)
    report = {
        "schema": "rea-windows7-lab-assessment-v1",
        "as_of": manifest["as_of"],
        "architectures": {},
    }
    for arch in ARCHITECTURES:
        entry = manifest["architectures"][arch]
        vm = entry["vm"]
        checklist = entry["checklist"]
        ready = prerequisites_met(vm)
        statuses = {name: checklist[name]["status"] for name in CHECK_NAMES}
        report["architectures"][arch] = {
            "vm_id": vm["vm_id"],
            "prerequisites_met": ready,
            "statuses": statuses,
            "any_executed": any(s not in NOT_EXECUTED_STATUSES for s in statuses.values()),
        }
    return report


def render(manifest, report):
    lines = [
        "# REA-010/REA-011 — lab de validação Windows 7 SP1 (gate aplicado por código)", "",
        "**Referência:** " + manifest["as_of"], "",
        "Gerado por `tools/rea_windows7_lab.py`. Complementa, sem substituir, "
        "[WINDOWS7_LAB.md](../WINDOWS7_LAB.md) e "
        "[WINDOWS7_VALIDATION_RECORD.md](../WINDOWS7_VALIDATION_RECORD.md). "
        "CI Linux/Python verde NUNCA comprova comportamento de driver em Windows 7.", "",
        "## Pré-requisitos por arquitetura", "",
        "| Arquitetura | VM | snapshot_id + authorized_operator | Algum item já executado |",
        "|---|---|---|---|",
    ]
    for arch in ARCHITECTURES:
        info = report["architectures"][arch]
        lines.append("| %s | %s | %s | %s |" % (
            arch, info["vm_id"],
            "ok" if info["prerequisites_met"] else "faltando",
            "sim" if info["any_executed"] else "não"))
    lines += ["", "## Checklist", "",
              "| Arquitetura | Verificação | Status |", "|---|---|---|"]
    for arch in ARCHITECTURES:
        statuses = report["architectures"][arch]["statuses"]
        for name in CHECK_NAMES:
            lines.append("| %s | %s | %s |" % (arch, name, statuses[name]))
    lines += ["", "## Regras aplicadas por código", "",
              "1. Sem `snapshot_id` e `authorized_operator`, nenhum item sai de "
              "`bloqueado`/`não testado`.",
              "2. Vocabulário de status restrito a aprovado/reprovado/bloqueado/não testado, "
              "com evidência obrigatória fora desses dois últimos.",
              "3. Transições Frozen/Thawed só são registradas com `authorized: true` e "
              "`safe: true` explícitos.",
              "4. A mesma referência de evidência não pode valer para x86 e x64.",
              "5. Evidência `ci_linux_python` nunca sustenta aprovado/reprovado; serve "
              "apenas para não testado/bloqueado.", "",
              "Validar: python -m tools.rea_windows7_lab --check",
              "Regerar este arquivo: python -m tools.rea_windows7_lab --write", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--write", action="store_true")
    modes.add_argument("--json", action="store_true")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = pathlib.Path(args.root)
    try:
        manifest = json.loads(
            (root / "docs/coverage/windows7_lab_manifest.json").read_text(encoding="utf-8"))
        report = assess(manifest)
        document = render(manifest, report)
        target = root / "docs/coverage/WINDOWS7_LAB_STATUS.md"
        if args.check:
            if not target.is_file() or target.read_text(encoding="utf-8") != document:
                raise LabError("Windows 7 lab status is stale; regenerate and commit")
            print("REA Windows 7 lab manifest valid")
        elif args.write:
            target.write_text(document, encoding="utf-8")
            print("Windows 7 lab status report updated")
        elif args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(document, end="")
        return 0
    except (OSError, ValueError) as exc:
        print("REA Windows 7 lab ERROR: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
