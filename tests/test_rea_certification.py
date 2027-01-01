"""Synthetic certification gate tests; no commercial executables or keys in Git."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tools.rea_certification import (
    CLAIMS, CertificateError, assess, check_contract, check_receipt,
    check_scenario_matrix, render, safe_path, sha_file, verify_claim_policy,
)


def policy_pending():
    return {"schema": "rea-certification-v1", "as_of": "2026-10-29",
            "claims": [{"id": k, "status": "pending", "receipt": None,
                        "receipt_sha256": None, "signature": None,
                        "signer": None} for k in CLAIMS]}


class CertificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = pathlib.Path(self.temp.name)
        self.root = self.base / "repo"
        (self.root / "docs/coverage").mkdir(parents=True)
        (self.root / "docs/progress").mkdir(parents=True)
        self.scope = {"as_of": "2026-10-29", "source_archive": {
            "sha256": "a" * 64}}
        (self.root / "docs/coverage/scope.json").write_text(
            json.dumps(self.scope), encoding="utf-8")
        (self.root / "docs/progress/tasks.json").write_text(json.dumps({
            "as_of": "2026-10-29", "tasks": []}), encoding="utf-8")

    def fake_assess(self, policy, complete=False, trust=None):
        return self._mocked_assess(policy, complete, trust)

    def _mocked_assess(self, policy, complete, trust):
        fake_tasks = {"REA-001": {"status": "done" if complete else "todo"}}
        with mock.patch("tools.rea_certification.measure", return_value={
                "full_coverage_certified": bool(complete)}), mock.patch(
                    "tools.rea_certification.validate_tasks",
                    return_value=fake_tasks):
            return assess(self.root, policy, trust)

    def test_pending_claims_have_full_gate_coverage(self):
        self.assertEqual([x["id"] for x in verify_claim_policy(policy_pending())],
                         list(CLAIMS))

    def test_missing_required_gate_fails(self):
        p = policy_pending()
        p["claims"].pop(4)
        with self.assertRaisesRegex(CertificateError, "Missing"):
            verify_claim_policy(p)

    def test_reordered_required_gate_fails(self):
        p = policy_pending()
        p["claims"].reverse()
        with self.assertRaises(CertificateError):
            verify_claim_policy(p)

    def test_pending_with_positive_receipt_rejected(self):
        p = policy_pending()
        p["claims"][0]["receipt"] = "docs/certification/receipts/forged.json"
        with self.assertRaisesRegex(CertificateError, "Pending"):
            verify_claim_policy(p)

    def test_manual_verified_field_without_signed_receipt_fails(self):
        p = policy_pending()
        p["claims"][0]["status"] = "verified"
        with self.assertRaisesRegex(CertificateError, "signed receipt"):
            verify_claim_policy(p)

    def test_untrusted_paths_and_escape_rejected(self):
        with self.assertRaisesRegex(CertificateError, "Invalid"):
            safe_path(self.root, "docs/../secret.pem")
        with self.assertRaises(CertificateError):
            safe_path(self.root, "/etc/passwd")
        with self.assertRaises(CertificateError):
            safe_path(self.root, "docs/certification/../../secret")

    def test_symlink_outside_repository_rejected(self):
        outside = self.base / "outside"
        outside.write_text("secret")
        link = self.root / "docs/coverage/link.txt"
        link.symlink_to(outside)
        with self.assertRaisesRegex(CertificateError, "escapes"):
            safe_path(self.root, "docs/coverage/link.txt")

    def test_blocked_coverage_cannot_be_certified(self):
        r = self.fake_assess(policy_pending(), complete=False)
        self.assertFalse(r["certified"])
        self.assertIn("Global coverage gate is not certified", r["blockers"])
        self.assertEqual(r["signed_receipts_present"], 0)
        self.assertEqual(r["tasks_done"], 0)
        self.assertEqual(r["signed_receipts_required"], 8)

    def test_even_complete_coverage_with_no_signatures_is_blocked(self):
        r = self.fake_assess(policy_pending(), complete=True)
        self.assertFalse(r["certified"])
        self.assertTrue(r["coverage_passed"])
        self.assertIn("Trusted external review keys not provided", r["blockers"])
        self.assertEqual(len([x for x in r["blockers"] if x.startswith("Unsigned")]), 8)

    def test_status_never_labels_pending_certificate_success(self):
        text = render(policy_pending(), self.fake_assess(policy_pending(), True))
        self.assertIn("NAO CERTIFICADO", text)
        self.assertIn("windows7_x64 | pending", text)

    def test_digest_rejects_size_expansion(self):
        test = self.root / "docs/coverage/digest.txt"
        test.write_bytes(b"abc")
        self.assertEqual(sha_file(test), hashlib.sha256(b"abc").hexdigest())
        with self.assertRaisesRegex(CertificateError, "too large"):
            sha_file(test, limit=2)

    def make_contract_ref(self, claim_id, functions=None):
        if functions is None:
            functions = [{"id": claim_id + "_fn1", "status": "documented",
                          "evidence": "synthetic trace for " + claim_id}]
        contract_dir = self.root / "docs/contracts"
        contract_dir.mkdir(parents=True, exist_ok=True)
        rel = "docs/contracts/" + claim_id + "_contract.json"
        path = self.root / rel
        path.write_text(json.dumps(
            {"schema": "rea-function-contract-v1", "functions": functions},
            sort_keys=True), encoding="utf-8")
        return {"path": rel, "sha256": sha_file(path)}

    def make_scenario_matrix_ref(self, claim_id, categories=None):
        if categories is None:
            categories = {c: [claim_id + "_" + c + "_1"]
                          for c in ("positive", "negative", "failure", "state")}
        matrix_dir = self.root / "docs/certification/scenarios"
        matrix_dir.mkdir(parents=True, exist_ok=True)
        rel = "docs/certification/scenarios/" + claim_id + "_matrix.json"
        path = self.root / rel
        doc = {"schema": "rea-scenario-matrix-v1"}
        doc.update(categories)
        path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
        return {"path": rel, "sha256": sha_file(path)}

    def make_signed_proof(self, claim_id, signer, private_key, trusted,
                           contract_functions=None, scenario_categories=None,
                           prohibited_content=None, evidence_type=None):
        receipt_dir = self.root / "docs/certification/receipts"
        proof_dir = self.root / "docs/certification/proofs"
        receipt_dir.mkdir(parents=True, exist_ok=True)
        proof_dir.mkdir(parents=True, exist_ok=True)
        artifact_rel = "docs/certification/proofs/" + claim_id + ".txt"
        artifact = self.root / artifact_rel
        artifact.write_text("Synthetic proof for "+claim_id, encoding="utf-8")
        if prohibited_content is None:
            prohibited_content = {"proprietary_code_copied": False,
                                   "protection_bypass_or_evasion": False}
        if evidence_type is None:
            evidence_type = ("windows7_vm_independent"
                              if claim_id in ("windows7_x86", "windows7_x64")
                              else "synthetic_test")
        payload = {
            "schema": "rea-signed-receipt-v1", "claim_id": claim_id,
            "scope_sha256": sha_file(self.root / "docs/coverage/scope.json"),
            "source_archive_sha256": self.scope["source_archive"]["sha256"],
            "result": "pass", "run_id": "synthetic-"+claim_id,
            "method": "synthetic test, not commercial software",
            "reviewed_at": "2026-10-29T12:00:00Z",
            "test_cases": ["fixture-"+claim_id],
            "artifacts": [{"path": artifact_rel, "sha256": sha_file(artifact)}],
            "contract": self.make_contract_ref(claim_id, contract_functions),
            "scenario_matrix": self.make_scenario_matrix_ref(claim_id, scenario_categories),
            "prohibited_content": prohibited_content,
            "evidence_type": evidence_type,
        }
        if claim_id in ("windows7_x86", "windows7_x64"):
            payload["platform"] = "windows7-sp1-" + claim_id.split("_")[-1]
        receipt_rel = "docs/certification/receipts/"+claim_id+".json"
        signature_rel = "docs/certification/receipts/"+claim_id+".sig"
        file = self.root / receipt_rel
        signature = self.root / signature_rel
        file.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(private_key),
                        "-out", str(signature), str(file)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
        return {
            "id": claim_id, "status": "verified", "receipt": receipt_rel,
            "receipt_sha256": sha_file(file), "signature": signature_rel,
            "signer": signer,
        }

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_external_signatures_and_independent_review_are_real(self):
        trust = self.base / "trusted_keys"
        trust.mkdir()
        keys = {}
        for ident in ("ExecutorA", "AuditorB"):
            private = self.base / (ident + ".key")
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "RSA",
                 "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            with (trust / (ident + ".pem")).open("wb") as dest:
                subprocess.run(
                    ["openssl", "pkey", "-in", str(private), "-pubout"],
                    stdout=dest, stderr=subprocess.PIPE, check=True)
            keys[ident] = private
        policy = policy_pending()
        for i, ident in enumerate(CLAIMS):
            signer = "AuditorB" if ident == "independent_review" else "ExecutorA"
            policy["claims"][i] = self.make_signed_proof(
                ident, signer, keys[signer], trust)
        r = self.fake_assess(policy, complete=True, trust=trust)
        self.assertTrue(r["certified"])
        self.assertTrue(r["signatures_verified_externally"])
        self.assertEqual(r["signed_receipts_present"], 8)
        # Tampering cannot pass after a verified signature.
        receipt = self.root / policy["claims"][0]["receipt"]
        receipt.write_text(receipt.read_text() + " ", encoding="utf-8")
        with self.assertRaisesRegex(CertificateError, "digest mismatch"):
            self.fake_assess(policy, complete=True, trust=trust)
        # Self-declared success without trusted public keys is insufficient.
        receipt.write_text(receipt.read_text()[:-1], encoding="utf-8")
        self.assertFalse(self.fake_assess(policy, complete=True)["certified"])
        # Repo-provided public keys cannot become their own trust anchors.
        with self.assertRaisesRegex(CertificateError, "outside repository"):
            self.fake_assess(policy, complete=True, trust=self.root)

    def make_trusted_full_policy(self, **overrides_by_claim):
        """Build a fully-signed policy; overrides_by_claim maps claim id to
        kwargs forwarded to make_signed_proof (for the negative-path tests)."""
        trust = self.base / "trusted_keys"
        if not trust.is_dir():
            trust.mkdir()
        keys = {}
        for ident in ("ExecutorA", "AuditorB"):
            private = self.base / (ident + ".key")
            if not private.is_file():
                subprocess.run(
                    ["openssl", "genpkey", "-algorithm", "RSA",
                     "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(private)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                with (trust / (ident + ".pem")).open("wb") as dest:
                    subprocess.run(
                        ["openssl", "pkey", "-in", str(private), "-pubout"],
                        stdout=dest, stderr=subprocess.PIPE, check=True)
            keys[ident] = private
        policy = policy_pending()
        for i, ident in enumerate(CLAIMS):
            signer = "AuditorB" if ident == "independent_review" else "ExecutorA"
            policy["claims"][i] = self.make_signed_proof(
                ident, signer, keys[signer], trust,
                **overrides_by_claim.get(ident, {}))
        return policy, trust

    # -- Rule 1: traceable contract, unknowns never silently omitted. -----

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_receipt_without_contract_is_rejected(self):
        policy, trust = self.make_trusted_full_policy()
        receipt_path = self.root / policy["claims"][0]["receipt"]
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        del data["contract"]
        receipt_path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        policy["claims"][0]["receipt_sha256"] = sha_file(receipt_path)
        with self.assertRaisesRegex(CertificateError, "traceable function contract"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_contract_function_with_unresolved_status_is_rejected(self):
        policy, trust = self.make_trusted_full_policy(inventory={
            "contract_functions": [{"id": "fn1", "status": "maybe"}]})
        with self.assertRaisesRegex(CertificateError, "not explicitly documented or unknown"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_documented_function_without_evidence_is_rejected(self):
        policy, trust = self.make_trusted_full_policy(inventory={
            "contract_functions": [{"id": "fn1", "status": "documented"}]})
        with self.assertRaisesRegex(CertificateError, "lacks traceable evidence"):
            self.fake_assess(policy, complete=True, trust=trust)

    def test_check_contract_requires_nonempty_function_list(self):
        contract_dir = self.root / "docs/contracts"
        contract_dir.mkdir(parents=True, exist_ok=True)
        path = contract_dir / "solo_contract.json"
        path.write_text(json.dumps(
            {"schema": "rea-function-contract-v1", "functions": []}), encoding="utf-8")
        with self.assertRaisesRegex(CertificateError, "lists no functions"):
            check_contract(self.root, {
                "path": "docs/contracts/solo_contract.json",
                "sha256": sha_file(path)})

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_unknown_function_is_accepted_without_evidence_but_counted(self):
        policy, trust = self.make_trusted_full_policy(inventory={
            "contract_functions": [{"id": "fn1", "status": "unknown"}]})
        r = self.fake_assess(policy, complete=True, trust=trust)
        self.assertEqual(r["unknown_functions_remaining"], 1)

    # -- Rule 2: mandatory scenario matrix (positive/negative/failure/state).

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_receipt_without_scenario_matrix_is_rejected(self):
        policy, trust = self.make_trusted_full_policy()
        receipt_path = self.root / policy["claims"][0]["receipt"]
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        del data["scenario_matrix"]
        receipt_path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        policy["claims"][0]["receipt_sha256"] = sha_file(receipt_path)
        with self.assertRaisesRegex(CertificateError, "mandatory scenario matrix"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_scenario_matrix_missing_a_required_category_is_rejected(self):
        policy, trust = self.make_trusted_full_policy(semantics={
            "scenario_categories": {
                "positive": ["p1"], "negative": ["n1"], "failure": ["f1"], "state": []}})
        with self.assertRaisesRegex(CertificateError, "missing distinct cases for category: state"):
            self.fake_assess(policy, complete=True, trust=trust)

    def test_check_scenario_matrix_rejects_duplicate_cases(self):
        ref = self.make_scenario_matrix_ref("dup", {
            "positive": ["p1", "p1"], "negative": ["n1"], "failure": ["f1"], "state": ["s1"]})
        with self.assertRaisesRegex(CertificateError, "positive"):
            check_scenario_matrix(self.root, ref)

    # -- Rule 3: synthetic AND Windows 7 VM evidence, never one for the other.

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_windows7_claim_cannot_declare_synthetic_evidence_type(self):
        policy, trust = self.make_trusted_full_policy(
            windows7_x86={"evidence_type": "synthetic_test"})
        with self.assertRaisesRegex(CertificateError, "Evidence type does not match"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_non_windows_claim_cannot_declare_vm_evidence_type(self):
        policy, trust = self.make_trusted_full_policy(
            structural={"evidence_type": "windows7_vm_independent"})
        with self.assertRaisesRegex(CertificateError, "Evidence type does not match"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_full_certification_carries_both_evidence_types(self):
        policy, trust = self.make_trusted_full_policy()
        r = self.fake_assess(policy, complete=True, trust=trust)
        self.assertTrue(r["certified"])

    # -- Rule 4: "100%"/certified only when zero unknowns remain. ---------

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_any_unknown_function_blocks_full_certification(self):
        policy, trust = self.make_trusted_full_policy(drivers={
            "contract_functions": [{"id": "driver_fn", "status": "unknown"}]})
        r = self.fake_assess(policy, complete=True, trust=trust)
        self.assertFalse(r["certified"])
        self.assertTrue(any("unknown function" in b for b in r["blockers"]))
        self.assertEqual(r["unknown_functions_remaining"], 1)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_zero_unknowns_required_for_certified_status_text(self):
        policy, trust = self.make_trusted_full_policy(drivers={
            "contract_functions": [{"id": "driver_fn", "status": "unknown"}]})
        r = self.fake_assess(policy, complete=True, trust=trust)
        text = render(policy, r)
        self.assertIn("NAO CERTIFICADO", text)

    # -- Rule 5: explicit, auditable prohibition of proprietary copies and
    #    protection bypass/evasion content. -------------------------------

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_declared_proprietary_copy_fails_the_run(self):
        policy, trust = self.make_trusted_full_policy(equivalence={
            "prohibited_content": {"proprietary_code_copied": True,
                                    "protection_bypass_or_evasion": False}})
        with self.assertRaisesRegex(CertificateError, "Prohibited content declared"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_declared_protection_bypass_fails_the_run(self):
        policy, trust = self.make_trusted_full_policy(equivalence={
            "prohibited_content": {"proprietary_code_copied": False,
                                    "protection_bypass_or_evasion": True}})
        with self.assertRaisesRegex(CertificateError, "Prohibited content declared"):
            self.fake_assess(policy, complete=True, trust=trust)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_missing_prohibited_content_declaration_fails_the_run(self):
        policy, trust = self.make_trusted_full_policy()
        receipt_path = self.root / policy["claims"][0]["receipt"]
        data = json.loads(receipt_path.read_text(encoding="utf-8"))
        del data["prohibited_content"]
        receipt_path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        policy["claims"][0]["receipt_sha256"] = sha_file(receipt_path)
        with self.assertRaisesRegex(CertificateError, "prohibited-content declaration"):
            self.fake_assess(policy, complete=True, trust=trust)


    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_independent_review_requires_distinct_cryptographic_key(self):
        policy, trust = self.make_trusted_full_policy()
        review_index = CLAIMS.index("independent_review")
        policy["claims"][review_index] = self.make_signed_proof(
            "independent_review", "AuditorB", self.base / "ExecutorA.key", trust)
        public_key = (trust / "ExecutorA.pem").read_bytes()
        for encoding in (public_key, public_key + b"\n"):
            with self.subTest(extra_newline=encoding != public_key):
                (trust / "AuditorB.pem").write_bytes(encoding)
                result = self.fake_assess(policy, complete=True, trust=trust)
                self.assertTrue(result["signatures_verified_externally"])
                self.assertFalse(result["certified"])
                self.assertIn("Independent reviewer shares an executor public key",
                              result["blockers"])


    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL unavailable")
    def test_unsupported_public_key_algorithm_is_rejected(self):
        policy, trust = self.make_trusted_full_policy()
        private_key = self.base / "unsupported-ec.key"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
             "ec_paramgen_curve:P-256", "-out", str(private_key)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
        with (trust / "AuditorB.pem").open("wb") as dest:
            subprocess.run(
                ["openssl", "pkey", "-in", str(private_key), "-pubout"],
                stdout=dest, stderr=subprocess.PIPE, check=True)
        policy["claims"][CLAIMS.index("independent_review")] = self.make_signed_proof(
            "independent_review", "AuditorB", private_key, trust)
        with self.assertRaisesRegex(CertificateError, "supported RSA public key"):
            self.fake_assess(policy, complete=True, trust=trust)


if __name__ == "__main__":
    unittest.main()
