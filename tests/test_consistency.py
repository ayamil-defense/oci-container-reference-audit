import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

import oci_reference_audit as tool

NAME = "registry.example.invalid/team/demo"
A, B = "a" * 64, "b" * 64
POLICY = tool.Policy(consistent_tag_digests=True)

def ref(tag, digest=A, name=NAME, algorithm="sha256"):
    return f"{name}:{tag}@{algorithm}:{digest}"

class ConsistencyTests(unittest.TestCase):
    def test_opt_in_default_unchanged(self):
        refs = [ref("v1"), ref("v1", B)]
        self.assertEqual(tool.audit(refs)["passing"], 2)
        self.assertEqual(tool.audit(refs, POLICY)["failing"], 2)

    def test_all_conflicting_entries_including_identical_duplicates(self):
        refs = [ref("v1"), ref("v2"), ref("v1", B), ref("v1")]
        r = tool.audit(refs, POLICY)
        self.assertEqual(r["counts"]["TAG_DIGEST_CONFLICT"], 3)
        self.assertEqual(r["findings"], [
            {"entry": i, "code": "TAG_DIGEST_CONFLICT"} for i in (1, 3, 4)
        ])
        self.assertEqual(r["report_version"], 4)

    def test_identical_values_pass(self):
        self.assertEqual(tool.audit([ref("v1"), ref("v1")], POLICY)["passing"], 2)

    def test_case_name_port_and_tag_are_literal(self):
        refs = [ref("v1"), ref("V1", B), ref("v1", B, "REGISTRY.example.invalid/team/demo"),
                ref("v1", B, "registry.example.invalid:443/team/demo"), ref("v1", B, "team/demo")]
        self.assertEqual(tool.audit(refs, POLICY)["passing"], len(refs))

    def test_cross_algorithm_not_a_contradiction(self):
        refs = [ref("v1"), ref("v1", "b" * 128, algorithm="sha512")]
        r = tool.audit(refs, tool.Policy("registered", consistent_tag_digests=True))
        self.assertEqual(r["passing"], 2)

    def test_invalid_or_policy_failed_entries_are_not_reclassified(self):
        refs = [ref("v1"), ref("v1", "z"*64), ref("v1", "a"*128, algorithm="sha512"),
                NAME+":"+ "v1", NAME+"@sha256:"+B]
        r = tool.audit(refs, POLICY)
        self.assertEqual(r["counts"]["TAG_DIGEST_CONFLICT"], 0)
        self.assertEqual(r["passing"], 2)
        self.assertEqual(tool.audit([ref("v1"), ref("v1", B)],
                         tool.Policy(digest_only=True, consistent_tag_digests=True))
                         ["counts"]["TAG_WITH_DIGEST_NOT_ALLOWED"], 2)

    def test_report_limit_privacy_and_no_network(self):
        refs = [ref("v1"), ref("v1", B), ref("v1"), ref("v1", B)]
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("network forbidden")):
            r = tool.audit(refs, POLICY, report_limit=1)
        self.assertEqual((r["failing"], r["omitted_findings"]), (4, 3))
        for output in (json.dumps(r), tool.render_text(r)):
            for secret in (NAME, A, B):
                self.assertNotIn(secret, output)

    def test_cli_example(self):
        root = Path(__file__).resolve().parents[1]
        cmd = [sys.executable, str(root/"oci_reference_audit.py"), str(root/"examples"/"tag-conflicts.json"), "--format", "json"]
        default = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        self.assertEqual(default.returncode, 0, default.stderr)
        flagged = subprocess.run(cmd+["--consistent-tag-digests"], capture_output=True, text=True, timeout=15)
        self.assertEqual(flagged.returncode, 1, flagged.stderr)
        self.assertEqual(json.loads(flagged.stdout)["counts"]["TAG_DIGEST_CONFLICT"], 2)

    def test_policy_type(self):
        with self.assertRaises(ValueError):
            tool.Policy(consistent_tag_digests=1)

if __name__ == "__main__":
    unittest.main()
