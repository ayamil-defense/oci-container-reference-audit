"""Synthetic bounded report context and raw local-byte fingerprints."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import oci_reference_audit as audit

BASE = "registry.example.invalid/synthetic-only/demo"
SHA = "a" * 64
SCRIPT = Path(audit.__file__).resolve()


class ReviewContextTests(unittest.TestCase):
    def test_raw_identifiers_outside_named_reference_subset(self):
        for reference in ("b" * 128, "B" * 128, "SHA512:" + "b" * 128, "blake3:" + SHA):
            with self.subTest(reference=reference):
                self.assertEqual(audit.classify_reference(reference), "INVALID_REFERENCE")
        self.assertEqual(audit.classify_reference("team/" + "b" * 128 + "@sha256:" + SHA), "PINNED")

    def test_all_fixed_failure_codes_have_review_advice(self):
        self.assertEqual(set(audit.FINDING_ADVICE), set(audit.CODES) - set(audit.PASS_CODES))
        self.assertEqual(len(set(audit.FINDING_ADVICE.values())), len(audit.FINDING_ADVICE))

    def test_opt_in_is_nonmutating_and_counts_unchanged(self):
        report = audit.audit([BASE + ":latest", BASE + "@sha256:" + SHA, None], report_limit=1)
        data = b"synthetic file bytes"
        expanded = audit.include_review_context(report, data, evidence=True, explain=True)
        self.assertEqual(report["report_version"], 5)
        self.assertEqual(expanded["report_version"], 6)
        self.assertEqual(expanded["counts"], report["counts"])
        self.assertEqual(expanded["omitted_findings"], 1)
        self.assertNotIn("advice", report["findings"][0])
        self.assertNotIn("synthetic-only", json.dumps(expanded))
        self.assertNotIn(SHA, json.dumps(expanded))

    def test_cli_exact_bytes_determinism_and_optional_contract(self):
        data = b"\xef\xbb\xbf" + json.dumps({"schema_version": 1, "images": [
            {"reference": BASE + ":latest"}, {"reference": BASE + "@sha256:" + SHA},
            {"reference": BASE + ":mutable"}]}, indent=2).encode().replace(b"\n", b"\r\n")
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "synthetic-inventory.json"
            path.write_bytes(data)
            def run(*args):
                r = subprocess.run([sys.executable, str(SCRIPT), str(path), *args],
                                   capture_output=True, text=True, check=False)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(r.stderr, "")
                self.assertNotIn("synthetic-only", r.stdout)
                self.assertNotIn(SHA, r.stdout)
                self.assertNotIn(str(path), r.stdout)
                return r.stdout
            default = json.loads(run("--format", "json"))
            self.assertEqual(default["report_version"], 5)
            self.assertNotIn("evidence", default)
            self.assertNotIn("advice", default["findings"][0])
            args = ("--format", "json", "--include-evidence", "--explain-findings", "--report-limit", "1")
            raw = run(*args)
            self.assertEqual(raw, run(*args))
            report = json.loads(raw)
            self.assertEqual(report["report_version"], 6)
            self.assertEqual(report["evidence"], {
                "algorithm": "sha256", "basis": "raw_local_inventory_bytes",
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            self.assertEqual(report["findings"][0]["code"], "LATEST_TAG")
            self.assertIn("advice", report["findings"][0])
            self.assertEqual(report["omitted_findings"], 1)
            self.assertEqual(report["counts"], default["counts"])
            text = run("--include-evidence", "--explain-findings")
            self.assertIn("Local inventory bytes:", text)
            self.assertIn("Review the use of a mutable latest tag.", text)

    def test_cli_invalid_input_no_evidence(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "invalid.json"
            path.write_bytes(b"not json")
            result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--include-evidence",
                                     "--explain-findings", "--format", "json"],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "error: invalid_json")


if __name__ == "__main__":
    unittest.main()
