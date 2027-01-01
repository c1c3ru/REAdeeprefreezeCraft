"""Regression coverage for malformed certification metadata (synthetic only)."""
import hashlib
import json
import pathlib
import tempfile
import unittest

from tools.rea_certification import (
    CLAIMS, CertificateError, check_scenario_matrix, verify_claim_policy,
)


class MalformedCertificationTests(unittest.TestCase):
    def assert_certificate_error(self, call, diagnostic):
        try:
            call()
        except Exception as exc:
            self.assertIsInstance(exc, CertificateError)
            self.assertIn(diagnostic, str(exc))
        else:
            self.fail("Malformed metadata was accepted")

    @staticmethod
    def pending_policy():
        return {
            "schema": "rea-certification-v1",
            "claims": [{"id": claim, "status": "pending"} for claim in CLAIMS],
        }

    def test_extra_nonobject_gate_is_rejected_cleanly(self):
        policy = self.pending_policy()
        policy["claims"].append([])
        self.assert_certificate_error(
            lambda: verify_claim_policy(policy), "certification gate")

    def test_missing_gate_status_is_rejected_cleanly(self):
        policy = self.pending_policy()
        del policy["claims"][0]["status"]
        self.assert_certificate_error(
            lambda: verify_claim_policy(policy), "gate status")

    def test_nonstring_scenario_case_is_rejected_cleanly(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            rel = "docs/certification/scenarios/malformed.json"
            path = root / rel
            path.parent.mkdir(parents=True)
            for malformed in ({"case": "unexpected"}, ["unexpected"]):
                with self.subTest(malformed=malformed):
                    payload = {
                        "schema": "rea-scenario-matrix-v1",
                        "positive": [malformed],
                        "negative": ["negative-case"],
                        "failure": ["failure-case"],
                        "state": ["state-case"],
                    }
                    raw = json.dumps(payload).encode("utf-8")
                    path.write_bytes(raw)
                    ref = {"path": rel, "sha256": hashlib.sha256(raw).hexdigest()}
                    self.assert_certificate_error(
                        lambda: check_scenario_matrix(root, ref), "positive")


if __name__ == "__main__":
    unittest.main()
