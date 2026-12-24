#!/usr/bin/env python3
"""REA-012: evidence-cited contract matrix for the two REA-007/REA-008 routines.

Builds and validates per-routine preconditions, inputs, outputs, memory/state
effects and scenario coverage (positive/negative/failure-state/Windows-7-lab),
each clause carrying a citation to a specific evidence file and line (or line
range). Fails closed: a scenario that requires the Windows 7 SP1 lab can never
be marked as statically observed, and `validation_status` can never become
`equivalent`/`compatible` without non-empty, file-backed
`independent_validation_evidence`. Offline only; never executes the sample,
installs a driver, or reproduces proprietary code. Python 3.8+ stdlib.
"""
import argparse
import json
import pathlib
import re
import sys

SCENARIO_CATEGORIES = {"positive", "negative", "failure_state", "windows7_lab"}
SCENARIO_STATUSES = ("observed_static", "pending", "blocked")
VALIDATION_STATUSES = ("not_yet_validated", "equivalent", "compatible")
CITATION_RE = re.compile(r"^(docs/[\w\-./]+\.md)#L(\d+)(?:-L(\d+))?$")

CATEGORY_LABELS = {
    "positive": "positivo", "negative": "negativo",
    "failure_state": "falha/estado", "windows7_lab": "laboratório Windows 7",
}
SCENARIO_STATUS_LABELS = {
    "observed_static": "observado estaticamente",
    "pending": "pendente", "blocked": "bloqueado",
}
VALIDATION_STATUS_LABELS = {
    "not_yet_validated": "AINDA NÃO VALIDADO",
    "equivalent": "EQUIVALENTE (validado independentemente)",
    "compatible": "COMPATÍVEL (validado independentemente)",
}


class ContractError(ValueError):
    pass


def safe_doc_path(root, path):
    if (not isinstance(path, str) or not path.startswith("docs/") or "\\" in path
            or any(x in ("", ".", "..") for x in path.split("/"))):
        raise ContractError("Invalid evidence path: %r" % path)
    if root is None:
        return
    base = pathlib.Path(root).resolve()
    target = (base / path).resolve()
    if base not in target.parents or not target.is_file():
        raise ContractError("Evidence file missing or unsafe: " + path)


def check_citation(root, citation):
    if not isinstance(citation, str):
        raise ContractError("Citation must be a string: %r" % citation)
    match = CITATION_RE.fullmatch(citation)
    if not match:
        raise ContractError("Malformed evidence citation: %r" % citation)
    rel_path, start_s, end_s = match.group(1), match.group(2), match.group(3)
    safe_doc_path(root, rel_path)
    start = int(start_s)
    end = int(end_s) if end_s else start
    if start < 1 or end < start:
        raise ContractError("Invalid line range in citation: %r" % citation)
    if root is None:
        return
    target = (pathlib.Path(root).resolve() / rel_path)
    with target.open("r", encoding="utf-8") as handle:
        total_lines = sum(1 for _ in handle)
    if end > total_lines:
        raise ContractError(
            "Citation line out of range: %r (file has %d lines)" % (citation, total_lines))


def _require_text(value, message):
    if not isinstance(value, str) or not value.strip():
        raise ContractError(message)


def _validate_clause_list(root, routine, section, items):
    if not isinstance(items, list) or not items:
        raise ContractError("Missing %s for routine %s" % (section, routine))
    for item in items:
        if not isinstance(item, dict):
            raise ContractError("Malformed %s entry for %s" % (section, routine))
        _require_text(item.get("statement"), "Missing statement in %s for %s" % (section, routine))
        check_citation(root, item.get("evidence"))


def _validate_scenarios(root, routine, scenarios, all_scenario_ids):
    if not isinstance(scenarios, list) or not scenarios:
        raise ContractError("Missing scenarios for routine " + str(routine))
    categories_seen = set()
    for scenario in scenarios:
        sid = scenario.get("id")
        if not isinstance(sid, str) or not sid or sid in all_scenario_ids:
            raise ContractError("Invalid or duplicate scenario id: %r" % sid)
        all_scenario_ids.add(sid)
        category = scenario.get("category")
        if category not in SCENARIO_CATEGORIES:
            raise ContractError("Invalid scenario category for " + sid)
        categories_seen.add(category)
        _require_text(scenario.get("description"), "Missing description for scenario " + sid)
        evidence_list = scenario.get("evidence")
        if not isinstance(evidence_list, list) or not evidence_list:
            raise ContractError("Missing evidence for scenario " + sid)
        for citation in evidence_list:
            check_citation(root, citation)
        requires_lab = scenario.get("requires_windows7_lab")
        if type(requires_lab) is not bool:
            raise ContractError("requires_windows7_lab must be boolean for " + sid)
        status = scenario.get("status")
        if status not in SCENARIO_STATUSES:
            raise ContractError("Invalid scenario status for " + sid)
        if requires_lab or category == "windows7_lab":
            if status == "observed_static":
                raise ContractError("Lab-dependent scenario cannot be observed_static: " + sid)
            if status not in ("pending", "blocked"):
                raise ContractError("Lab-dependent scenario must be pending or blocked: " + sid)
            _require_text(scenario.get("blocked_reason"),
                          "Lab-dependent scenario missing blocked_reason: " + sid)
        elif status != "observed_static":
            raise ContractError(
                "Non-lab scenario must be observed_static (no lab claim without lab evidence): " + sid)
    missing = SCENARIO_CATEGORIES - categories_seen
    if missing:
        raise ContractError(
            "Routine %s missing scenario categories: %s" % (routine, sorted(missing)))


def validate(manifest, root=None):
    if not isinstance(manifest, dict) or manifest.get("schema") != "rea-contract-matrix-v1":
        raise ContractError("Unknown contract matrix schema")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(manifest.get("as_of", ""))):
        raise ContractError("Invalid as_of date")
    _require_text(manifest.get("objective"), "Missing objective")
    source = manifest.get("source_sample", {})
    if not isinstance(source, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(source.get("sha256", ""))):
        raise ContractError("Missing/invalid source_sample sha256")
    _require_text(source.get("name"), "Missing source_sample name")

    routines = manifest.get("routines")
    if not isinstance(routines, list) or len(routines) < 2:
        raise ContractError("At least two routine contracts required")
    routine_ids, all_scenario_ids = set(), set()
    for routine in routines:
        rid = routine.get("id")
        if not isinstance(rid, str) or not rid or rid in routine_ids:
            raise ContractError("Invalid or duplicate routine id: %r" % rid)
        routine_ids.add(rid)
        va_start, va_end = routine.get("va_start"), routine.get("va_end")
        if not (isinstance(va_start, str) and re.fullmatch(r"0x[0-9a-fA-F]+", va_start)):
            raise ContractError("Invalid va_start for routine " + rid)
        if not (isinstance(va_end, str) and re.fullmatch(r"0x[0-9a-fA-F]+", va_end)):
            raise ContractError("Invalid va_end for routine " + rid)
        if int(va_end, 16) <= int(va_start, 16):
            raise ContractError("va_end must exceed va_start for routine " + rid)
        _require_text(routine.get("description"), "Missing description for routine " + rid)
        for section in ("preconditions", "inputs", "outputs", "memory_state_effects"):
            _validate_clause_list(root, rid, section, routine.get(section))
        _validate_scenarios(root, rid, routine.get("scenarios"), all_scenario_ids)

    validation_status = manifest.get("validation_status")
    if validation_status not in VALIDATION_STATUSES:
        raise ContractError("Invalid validation_status")
    independent_evidence = manifest.get("independent_validation_evidence")
    if not isinstance(independent_evidence, list):
        raise ContractError("independent_validation_evidence must be a list")
    if validation_status in ("equivalent", "compatible") and not independent_evidence:
        raise ContractError(
            "validation_status %r requires non-empty independent_validation_evidence"
            % validation_status)
    for item in independent_evidence:
        if not isinstance(item, dict):
            raise ContractError("Malformed independent validation evidence entry")
        safe_doc_path(root, item.get("path"))
        _require_text(item.get("description"), "Independent validation evidence missing description")

    out_of_scope = manifest.get("out_of_scope_adjacent_evidence")
    if not isinstance(out_of_scope, list) or not out_of_scope:
        raise ContractError("Missing out_of_scope_adjacent_evidence")
    seen_paths = set()
    for item in out_of_scope:
        if not isinstance(item, dict):
            raise ContractError("Malformed out-of-scope evidence entry")
        path = item.get("path")
        if path in seen_paths:
            raise ContractError("Duplicate out-of-scope evidence path: %r" % path)
        safe_doc_path(root, path)
        seen_paths.add(path)
        _require_text(item.get("reason"), "Missing reason for out-of-scope evidence: %r" % path)

    clean_room = manifest.get("clean_room_notes")
    if not isinstance(clean_room, dict):
        raise ContractError("Missing clean_room_notes")
    if clean_room.get("forbids_proprietary_code") is not True:
        raise ContractError("clean_room_notes must forbid proprietary code")
    if clean_room.get("forbids_bypass_mechanisms") is not True:
        raise ContractError("clean_room_notes must forbid bypass/evasion mechanisms")
    _require_text(clean_room.get("statement"), "Missing clean_room_notes statement")

    unknowns = manifest.get("unknowns")
    if not isinstance(unknowns, list) or not unknowns:
        raise ContractError("unknowns must be a non-empty list")
    return manifest


def render(manifest):
    validate(manifest)
    lines = [
        "# REA-012 — Matriz de contratos e cenários de equivalência observável", "",
        "**Referência:** " + manifest["as_of"],
        "**Amostra:** " + manifest["source_sample"]["name"] +
        ", SHA-256 `" + manifest["source_sample"]["sha256"] + "`.", "",
        "**Objetivo:** " + manifest["objective"], "",
        "**Status de validação:** **" +
        VALIDATION_STATUS_LABELS[manifest["validation_status"]] + "**.", "",
    ]
    evidence = manifest["independent_validation_evidence"]
    if not evidence:
        lines += [
            "Nenhuma evidência de validação independente foi registrada; o controle em "
            "`tools/rea_contract_matrix.py` recusa `equivalent`/`compatible` nesse estado, "
            "portanto `validation_status` permanece `not_yet_validated`.", "",
        ]
    else:
        lines += ["## Evidência de validação independente", "",
                  "| Caminho | Descrição |", "|---|---|"]
        for item in evidence:
            lines.append("| %s | %s |" % (item["path"], item["description"]))
        lines.append("")

    for routine in manifest["routines"]:
        lines += [
            "## " + routine["id"] + " (`" + routine["va_start"] + ".." +
            routine["va_end"] + "`, fim exclusivo)", "",
            routine["description"], "",
            "### Pré-condições", "",
        ]
        for item in routine["preconditions"]:
            lines.append("- %s (%s)" % (item["statement"], item["evidence"]))
        lines += ["", "### Entradas", ""]
        for item in routine["inputs"]:
            lines.append("- %s (%s)" % (item["statement"], item["evidence"]))
        lines += ["", "### Saídas", ""]
        for item in routine["outputs"]:
            lines.append("- %s (%s)" % (item["statement"], item["evidence"]))
        lines += ["", "### Efeitos de memória/estado", ""]
        for item in routine["memory_state_effects"]:
            lines.append("- %s (%s)" % (item["statement"], item["evidence"]))
        lines += [
            "", "### Cenários", "",
            "| ID | Categoria | Status | Laboratório Win7? | Descrição | Evidência |",
            "|---|---|---|---|---|---|",
        ]
        for sc in routine["scenarios"]:
            lab = "sim" if sc["requires_windows7_lab"] else "não"
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                sc["id"], CATEGORY_LABELS[sc["category"]],
                SCENARIO_STATUS_LABELS[sc["status"]], lab, sc["description"],
                "; ".join(sc["evidence"])))
            if sc.get("blocked_reason"):
                lines.append("  - **Bloqueio (%s):** %s" % (sc["id"], sc["blocked_reason"]))
        lines.append("")

    lines += ["## Evidência adjacente fora de escopo", "",
              "| Caminho | Motivo da exclusão |", "|---|---|"]
    for item in manifest["out_of_scope_adjacent_evidence"]:
        lines.append("| %s | %s |" % (item["path"], item["reason"]))
    lines += ["", "## Notas de clean-room", "",
              manifest["clean_room_notes"]["statement"], ""]
    lines += ["## Desconhecidos e bloqueios globais", ""]
    for item in manifest["unknowns"]:
        lines.append("- " + item)
    lines += [
        "", "## Regra de conclusão", "",
        "Nunca declarar `validation_status` como `equivalent` ou `compatible` sem "
        "`independent_validation_evidence` não vazio e citando artefatos reais; o validador "
        "(`tools/rea_contract_matrix.py`) recusa essa combinação. Cenários dependentes de "
        "laboratório Windows 7 SP1 x86/x64 nunca podem ser marcados `observed_static`.", "",
        "Regenerar: python -m tools.rea_contract_matrix --write",
        "Validar: python -m tools.rea_contract_matrix --check", "",
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--json", action="store_true")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = pathlib.Path(args.root)
    try:
        manifest = json.loads(
            (root / "docs/contracts/rea012_contract_matrix.json").read_text(encoding="utf-8"))
        validate(manifest, root)
        document = render(manifest)
        target = root / "docs/analyses/REA012_CONTRACT_MATRIX.md"
        if args.check:
            if not target.is_file() or target.read_text(encoding="utf-8") != document:
                raise ContractError("Contract matrix document is stale; regenerate and commit")
            print("REA contract matrix valid; validation_status: " + manifest["validation_status"])
        elif args.write:
            target.write_text(document, encoding="utf-8")
            print("Contract matrix document generated")
        elif args.json:
            print(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            print(document, end="")
        return 0
    except (OSError, ValueError) as exc:
        print("REA contract matrix ERROR: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
