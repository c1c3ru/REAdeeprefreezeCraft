#!/usr/bin/env python3
"""Fail-closed REA internal certification, separate from ordinary CI success.

Requires full coverage, all tasks complete, hashed source-bound signed
receipts, independent reviewer and Win7 x86/x64 observations. Public keys
must be provided OUTSIDE this repository. Not an accredited certification.
Python 3.8+, stdlib; uses openssl only to verify receipts.

Each verified receipt must additionally carry (see CERTIFICATION_POLICY.md):
  1. A traceable function contract listing every function as "documented"
     (with evidence) or explicitly "unknown" — never silently omitted.
  2. A scenario matrix with positive, negative, failure and state cases.
  3. An "evidence_type" matching its claim: "windows7_vm_independent" for
     the two Windows 7 gates, "synthetic_test" for every other gate — one
     never substitutes for the other.
  4. Zero "unknown" contract functions anywhere, or the overall result is
     forced to NOT CERTIFIED regardless of how many receipts are signed.
  5. An explicit "prohibited_content" declaration; any claim of proprietary
     code copying or protection bypass/evasion fails the run immediately.
"""
import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

from .rea_coverage import measure
from .rea_progress import validate as validate_tasks

CLAIMS = ("inventory", "structural", "semantics", "equivalence",
          "drivers", "windows7_x86", "windows7_x64", "independent_review")
HASH = re.compile(r"^[0-9a-f]{64}$")
SIGNER = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{2,63}$")
CONTRACT_STATUSES = ("documented", "unknown")
SCENARIO_CATEGORIES = ("positive", "negative", "failure", "state")
EVIDENCE_TYPES = ("synthetic_test", "windows7_vm_independent")
WINDOWS_CLAIMS = ("windows7_x86", "windows7_x64")


class CertificateError(ValueError):
    pass


def sha_file(path, limit=64*1024*1024):
    result = hashlib.sha256()
    count = 0
    with pathlib.Path(path).open("rb") as handle:
        for part in iter(lambda: handle.read(1048576), b""):
            count += len(part)
            if count > limit:
                raise CertificateError("Evidence too large")
            result.update(part)
    return result.hexdigest()


def safe_path(root, name, prefix="docs/"):
    if (not isinstance(name, str) or not name.startswith(prefix) or
            "\\" in name or ":" in name or
            any(x in ("", ".", "..") for x in name.split("/"))):
        raise CertificateError("Invalid evidence path: " + repr(name))
    target = (pathlib.Path(root).resolve() / name).resolve()
    try:
        target.relative_to(pathlib.Path(root).resolve())
    except ValueError:
        raise CertificateError("Evidence escapes repository")
    if not target.is_file():
        raise CertificateError("Evidence file missing: " + name)
    return target


def verify_claim_policy(policy):
    if not isinstance(policy, dict) or policy.get("schema") != "rea-certification-v1":
        raise CertificateError("Invalid certification schema")
    records = policy.get("claims")
    if (not isinstance(records, list) or
            not all(isinstance(x, dict) for x in records) or
            [x.get("id") for x in records] != list(CLAIMS)):
        raise CertificateError("Missing, duplicate or unordered certification gate")
    for claim in records:
        if claim.get("status") not in ("pending", "verified"):
            raise CertificateError("Unknown gate status")
        fields = ("receipt", "receipt_sha256", "signature", "signer")
        if claim["status"] == "pending":
            if any(claim.get(k) is not None for k in fields):
                raise CertificateError("Pending claim has positive evidence")
        elif (not HASH.fullmatch(str(claim.get("receipt_sha256", ""))) or
              not SIGNER.fullmatch(str(claim.get("signer", ""))) or
              not all(isinstance(claim.get(k), str) and claim[k]
                      for k in ("receipt", "signature"))):
            raise CertificateError("Verified gate needs signed receipt")
    return records


def check_contract(root, contract_ref):
    if not isinstance(contract_ref, dict) or not contract_ref.get("path"):
        raise CertificateError("Receipt lacks a traceable function contract")
    path = safe_path(root, contract_ref["path"], "docs/contracts/")
    if sha_file(path) != contract_ref.get("sha256"):
        raise CertificateError("Contract digest mismatch")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "rea-function-contract-v1":
        raise CertificateError("Invalid function contract schema")
    functions = data.get("functions")
    if not isinstance(functions, list) or not functions:
        raise CertificateError("Function contract lists no functions")
    seen, unknown = set(), 0
    for entry in functions:
        if not isinstance(entry, dict):
            raise CertificateError("Malformed contract function entry")
        fid, status = entry.get("id"), entry.get("status")
        if not isinstance(fid, str) or not fid or fid in seen:
            raise CertificateError("Contract function id missing or duplicated")
        seen.add(fid)
        if status not in CONTRACT_STATUSES:
            raise CertificateError(
                "Contract function not explicitly documented or unknown: " + fid)
        if status == "documented" and not (
                isinstance(entry.get("evidence"), str) and entry["evidence"].strip()):
            raise CertificateError("Documented function lacks traceable evidence: " + fid)
        if status == "unknown":
            unknown += 1
    return {"total_functions": len(functions), "unknown_functions": unknown}


def check_scenario_matrix(root, matrix_ref):
    if not isinstance(matrix_ref, dict) or not matrix_ref.get("path"):
        raise CertificateError("Receipt lacks a mandatory scenario matrix")
    path = safe_path(root, matrix_ref["path"], "docs/certification/scenarios/")
    if sha_file(path) != matrix_ref.get("sha256"):
        raise CertificateError("Scenario matrix digest mismatch")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != "rea-scenario-matrix-v1":
        raise CertificateError("Invalid scenario matrix schema")
    counts = {}
    for category in SCENARIO_CATEGORIES:
        cases = data.get(category)
        if (not isinstance(cases, list) or not cases
                or not all(isinstance(x, str) and x for x in cases)
                or len(set(cases)) != len(cases)):
            raise CertificateError(
                "Scenario matrix missing distinct cases for category: " + category)
        counts[category] = len(cases)
    return counts


def check_prohibited_content(data):
    prohibited = data.get("prohibited_content")
    if (not isinstance(prohibited, dict) or
            not isinstance(prohibited.get("proprietary_code_copied"), bool) or
            not isinstance(prohibited.get("protection_bypass_or_evasion"), bool)):
        raise CertificateError(
            "Receipt missing the mandatory prohibited-content declaration")
    if prohibited["proprietary_code_copied"] or prohibited["protection_bypass_or_evasion"]:
        raise CertificateError(
            "Prohibited content declared: proprietary code copy or protection bypass")


def check_evidence_type(data, claim_id):
    evidence_type = data.get("evidence_type")
    if evidence_type not in EVIDENCE_TYPES:
        raise CertificateError("Receipt missing a valid evidence_type")
    expected = "windows7_vm_independent" if claim_id in WINDOWS_CLAIMS else "synthetic_test"
    if evidence_type != expected:
        raise CertificateError(
            "Evidence type does not match claim requirements: " + claim_id)
    return evidence_type


def check_receipt(root, record, scope_sha, archive_sha, trusted_keys=None):
    receipt = safe_path(root, record["receipt"], "docs/certification/receipts/")
    signature = safe_path(root, record["signature"], "docs/certification/receipts/")
    if sha_file(receipt, 1048576) != record["receipt_sha256"]:
        raise CertificateError("Receipt digest mismatch: " + record["id"])
    if not 32 <= signature.stat().st_size <= 16384:
        raise CertificateError("Invalid signature length")
    data = json.loads(receipt.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or any((
            data.get("schema") != "rea-signed-receipt-v1",
            data.get("claim_id") != record["id"],
            data.get("scope_sha256") != scope_sha,
            data.get("source_archive_sha256") != archive_sha,
            data.get("result") != "pass")):
        raise CertificateError("Receipt provenance/claim mismatch")
    if not all(isinstance(data.get(k), str) and data[k].strip()
               for k in ("run_id", "method", "reviewed_at")):
        raise CertificateError("Receipt lacking execution provenance")
    cases = data.get("test_cases")
    if (not isinstance(cases, list) or not cases or len(set(cases)) != len(cases)
            or not all(isinstance(x, str) and x for x in cases)):
        raise CertificateError("Receipt missing unique test cases")
    if record["id"] in ("windows7_x86", "windows7_x64"):
        if data.get("platform") != "windows7-sp1-"+record["id"].split("_")[-1]:
            raise CertificateError("Wrong Windows 7 architecture")
    artifacts = data.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise CertificateError("Receipt has no evidence artifacts")
    paths = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise CertificateError("Malformed receipt artifact")
        name, expected = artifact.get("path"), artifact.get("sha256")
        if name in paths or not HASH.fullmatch(str(expected)):
            raise CertificateError("Repeated or unhashed artifact")
        paths.add(name)
        if sha_file(safe_path(root, name)) != expected:
            raise CertificateError("Evidence digest mismatch: "+name)
    contract_summary = check_contract(root, data.get("contract"))
    scenario_summary = check_scenario_matrix(root, data.get("scenario_matrix"))
    check_prohibited_content(data)
    evidence_type = check_evidence_type(data, record["id"])
    key_fingerprint = None
    if trusted_keys is not None:
        base, trust = pathlib.Path(root).resolve(), pathlib.Path(trusted_keys).resolve()
        if base == trust or base in trust.parents:
            raise CertificateError("Trusted keys must live outside repository")
        key = trust / (record["signer"] + ".pem")
        if not key.is_file() or key.is_symlink():
            raise CertificateError("Missing external trusted signer key")
        if not shutil.which("openssl"):
            raise CertificateError("OpenSSL needed to verify attestations")
        canonical = subprocess.run(
            ["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
            check=False)
        if canonical.returncode or not canonical.stdout:
            raise CertificateError("Trusted signer public key is invalid")
        # Verify the exact public key and derive its mathematical RSA identity.
        # Other algorithms are not accepted until their identity rules are defined.
        with tempfile.TemporaryDirectory(prefix="rea-review-key-") as key_dir:
            canonical_key = pathlib.Path(key_dir) / "public.der"
            canonical_key.write_bytes(canonical.stdout)
            rsa_identity = subprocess.run(
                ["openssl", "rsa", "-pubin", "-inform", "DER",
                 "-in", str(canonical_key), "-RSAPublicKey_out", "-outform", "DER"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
                check=False)
            if rsa_identity.returncode or not rsa_identity.stdout:
                raise CertificateError("Trusted signer must use a supported RSA public key")
            key_fingerprint = hashlib.sha256(rsa_identity.stdout).hexdigest()
            p = subprocess.run(
                ["openssl", "dgst", "-sha256", "-keyform", "DER",
                 "-verify", str(canonical_key), "-signature", str(signature),
                 str(receipt)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
                check=False)
        if p.returncode or b"Verified OK" not in p.stdout:
            raise CertificateError("Cryptographic signature rejected")
    return {
        "artifacts": paths,
        "unknown_functions": contract_summary["unknown_functions"],
        "total_functions": contract_summary["total_functions"],
        "scenario_matrix": scenario_summary,
        "evidence_type": evidence_type,
        "key_fingerprint": key_fingerprint,
    }


def assess(root, policy, trusted_keys=None):
    root = pathlib.Path(root)
    records = verify_claim_policy(policy)
    scopefile = root / "docs/coverage/scope.json"
    scope = json.loads(scopefile.read_text(encoding="utf-8"))
    progress = json.loads((root / "docs/progress/tasks.json").read_text(encoding="utf-8"))
    coverage = measure(scope, root)
    tasks = validate_tasks(progress, root)
    blockers = []
    if not coverage["full_coverage_certified"]:
        blockers.append("Global coverage gate is not certified")
    if any(v["status"] != "done" for v in tasks.values()):
        blockers.append("Project tasks not all completed")
    if scope.get("as_of") != progress.get("as_of"):
        blockers.append("Scope/progress checkpoint dates differ")
    receipt_proofs = {}
    for record in records:
        if record["status"] != "verified":
            blockers.append("Unsigned/missing proof: " + record["id"])
        else:
            receipt_proofs[record["id"]] = dict(check_receipt(
                root, record, sha_file(scopefile),
                scope["source_archive"]["sha256"], trusted_keys),
                signer=record["signer"])
    if len(receipt_proofs) == len(CLAIMS):
        auditor = receipt_proofs["independent_review"]["signer"]
        if auditor in {x["signer"] for name, x in receipt_proofs.items()
                       if name != "independent_review"}:
            blockers.append("Independent reviewer is also evidence executor")
        elif trusted_keys is not None:
            auditor_key = receipt_proofs["independent_review"]["key_fingerprint"]
            if auditor_key in {
                    proof["key_fingerprint"] for name, proof in receipt_proofs.items()
                    if name != "independent_review"}:
                blockers.append("Independent reviewer shares an executor public key")
        if receipt_proofs["windows7_x86"]["artifacts"] == receipt_proofs["windows7_x64"]["artifacts"]:
            blockers.append("Windows 7 x86/x64 receipts use identical artifacts")
    if trusted_keys is None:
        blockers.append("Trusted external review keys not provided")
    unknown_functions_total = sum(x["unknown_functions"] for x in receipt_proofs.values())
    if unknown_functions_total > 0:
        blockers.append(
            "%d unknown function(s) remain in contracts; cannot certify as complete"
            % unknown_functions_total)
    return {
        "schema": "rea-certification-assessment-v1",
        "certified": not blockers,
        "coverage_passed": coverage["full_coverage_certified"],
        "tasks_done": sum(x["status"] == "done" for x in tasks.values()),
        "tasks_total": len(tasks),
        "signed_receipts_present": len(receipt_proofs),
        "signed_receipts_required": len(CLAIMS),
        "signatures_verified_externally": (trusted_keys is not None and
                                           len(receipt_proofs) == len(CLAIMS)),
        "unknown_functions_remaining": unknown_functions_total,
        "blockers": blockers,
        "level": "internal_auditable_attestation_not_accredited",
    }


def render(policy, report):
    lines = [
        "# REA — certificacao auditavel", "",
        "**Referencia:** "+policy["as_of"],
        "**Resultado:** "+("CERTIFICADO INTERNAMENTE" if report["certified"]
                           else "NAO CERTIFICADO")+".", "",
        "Esta certificacao e interna e nao substitui auditoria externa independente.",
        "CI Linux verde nao comprova comportamento em Windows 7.", "",
        "- Etapas concluidas: **%d/%d**." % (report["tasks_done"], report["tasks_total"]),
        "- Gate de cobertura integral: **%s**." %
        ("aprovado" if report["coverage_passed"] else "pendente"),
        "- Recibos assinados: **%d/%d**." %
        (report["signed_receipts_present"], report["signed_receipts_required"]),
        "- Assinaturas verificadas com chaves externas: **%s**." %
        ("sim" if report["signatures_verified_externally"] else "nao"),
        "- Funcoes desconhecidas remanescentes nos contratos: **%d**." %
        report["unknown_functions_remaining"],
        "", "## Criterios independentes", "",
        "| Criterio | Estado |", "|---|---|",
    ]
    for claim in policy["claims"]:
        lines.append("| "+claim["id"]+" | "+claim["status"]+" |")
    lines.extend(["", "## Bloqueios presentes", ""])
    lines.extend("- "+block for block in report["blockers"])
    lines.extend(["", "## Procedimento para emitir atestacao", "",
        "1. Fechar componentes, denominadores, instrucoes, CFG e drivers com hashes.",
        "2. Comprovar equivalencia observavel de contratos do original e da reimplementacao.",
        "3. Executar cenarios em VMs isoladas Win7 SP1 x86 e x64, com logs/snapshots distintos.",
        "4. Para cada criterio, gerar um recibo JSON vinculado aos hashes da amostra, do escopo e das evidencias.",
        "5. Assinar os recibos com chaves privadas que NUNCA entram no Git.",
        "6. Verificar assinaturas contra chaves publicas confiaveis FORA do repositorio.",
        "7. Exigir revisor independente distinto dos executores.",
        "", "Validar estado: python -m tools.rea_certification --check",
        "Tentar certificar: python -m tools.rea_certification --require-certified --trusted-keys /trust/keys",
        "Regerar este arquivo: python -m tools.rea_certification --write", "",
    ])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true")
    modes.add_argument("--write", action="store_true")
    modes.add_argument("--require-certified", action="store_true")
    modes.add_argument("--json", action="store_true")
    parser.add_argument("--root", default=".")
    parser.add_argument("--trusted-keys")
    args = parser.parse_args(argv)
    try:
        root = pathlib.Path(args.root).resolve()
        policy = json.loads((root / "docs/certification/claims.json").read_text(encoding="utf-8"))
        result = assess(root, policy, args.trusted_keys)
        status = render(policy, result)
        destination = root / "docs/certification/STATUS.md"
        if args.check:
            if not destination.is_file() or destination.read_text(encoding="utf-8") != status:
                raise CertificateError("Certification status out of sync")
            print("REA certification status valid: " +
                  ("CERTIFIED" if result["certified"] else "NOT CERTIFIED"))
        elif args.write:
            destination.write_text(status, encoding="utf-8")
            print("Certification report updated")
        elif args.json:
            print(json.dumps(result, sort_keys=True, indent=2))
        elif args.require_certified:
            if not result["certified"]:
                print("NOT CERTIFIED: " + "; ".join(result["blockers"]), file=sys.stderr)
                return 2
            print("Internal certification passed")
        else:
            print(status, end="")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print("REA certification ERROR: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
