import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

import oci_reference_audit as tool

D = "a" * 64
P = tool.Policy(require_explicit_registry=True)

def ref(name, digest=D, algorithm="sha256"):
    return f"{name}@{algorithm}:{digest}"

class ExplicitRegistryTests(unittest.TestCase):
    def test_default_stays_permissive(self):
        refs = [ref("demo"), ref("team/demo"), ref("demo.local"), ref("team/demo:v1")]
        self.assertEqual(tool.audit(refs)["passing"], 4)
        self.assertEqual(tool.audit(refs, P)["counts"]["EXPLICIT_REGISTRY_REQUIRED"], 4)

    def test_literal_hosts(self):
        names = ["registry.example.invalid/team/demo", "localhost/demo:stable",
                 "registry:5000/team/demo", "127.0.0.1:5000/demo",
                 "[2001:db8::1]:443/team/demo", "REGISTRY.EXAMPLE.INVALID/demo"]
        for name in names:
            with self.subTest(name=name):
                self.assertIn(tool.classify_reference(ref(name), P), tool.PASS_CODES)

    def test_hostless_prefix_is_not_registry(self):
        self.assertEqual(tool.classify_reference(ref("team/demo"), P), "EXPLICIT_REGISTRY_REQUIRED")
        self.assertEqual(tool.classify_reference(ref("localhost"), P), "EXPLICIT_REGISTRY_REQUIRED")
        self.assertEqual(tool.classify_reference(ref("demo.local"), P), "EXPLICIT_REGISTRY_REQUIRED")

    def test_malformed_host_remains_invalid(self):
        for name in ["registry.example.invalid:0/demo", "bad..example.invalid/demo",
                     "[2001:db8::1/demo", "256.1.2.3/demo"]:
            self.assertEqual(tool.classify_reference(ref(name), P), "INVALID_REFERENCE")

    def test_original_findings_keep_precedence(self):
        refs = ["demo", "demo:latest", "demo:stable", "demo@sha256:bad",
                ref("demo", "b"*128, "sha512"), ref("demo", D, "unknown"), None]
        r = tool.audit(refs, P)
        self.assertEqual([x["code"] for x in r["findings"]],
                         [tool.classify_reference(x) for x in refs])
        self.assertEqual(r["counts"]["EXPLICIT_REGISTRY_REQUIRED"], 0)
        self.assertEqual(tool.classify_reference(ref("demo:stable"),
                         tool.Policy(digest_only=True, require_explicit_registry=True)),
                         "TAG_WITH_DIGEST_NOT_ALLOWED")

    def test_policy_combination(self):
        refs = [ref("demo:stable"), ref("demo:stable","b"*64),
                ref("registry.example.invalid/demo:stable"),
                ref("registry.example.invalid/demo:stable","b"*64)]
        r = tool.audit(refs, tool.Policy(consistent_tag_digests=True, require_explicit_registry=True))
        self.assertEqual(r["counts"]["EXPLICIT_REGISTRY_REQUIRED"], 2)
        self.assertEqual(r["counts"]["TAG_DIGEST_CONFLICT"], 2)
        self.assertEqual(r["report_version"], 4)
        self.assertTrue(r["policy"]["require_explicit_registry"])

    def test_registered_algorithm(self):
        r = tool.Policy("registered", require_explicit_registry=True)
        self.assertEqual(tool.classify_reference(ref("demo", "b"*128, "sha512"), r), "EXPLICIT_REGISTRY_REQUIRED")
        self.assertEqual(tool.classify_reference(ref("registry.example.invalid/demo", "b"*128, "sha512"), r), "PINNED")

    def test_ordinals_and_no_network(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("network forbidden")):
            r = tool.audit([ref("team/demo")]*3, P, report_limit=1)
        self.assertEqual(r["failing"], 3)
        self.assertEqual(r["omitted_findings"], 2)
        self.assertEqual(r["findings"], [{"entry":1,"code":"EXPLICIT_REGISTRY_REQUIRED"}])
        for value in (json.dumps(r), tool.render_text(r)):
            self.assertNotIn("team/demo", value)
            self.assertNotIn(D, value)

    def test_cli_fixture(self):
        root = Path(__file__).resolve().parents[1]
        cmd = [sys.executable,str(root/"oci_reference_audit.py"),
               str(root/"examples"/"registry-policy.json"),"--format","json"]
        result = subprocess.run(cmd, capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        result = subprocess.run(cmd+["--require-explicit-registry"],capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,1,result.stderr)
        self.assertEqual(json.loads(result.stdout)["counts"]["EXPLICIT_REGISTRY_REQUIRED"],2)

    def test_policy_bool(self):
        with self.assertRaises(ValueError):
            tool.Policy(require_explicit_registry="yes")

if __name__ == "__main__":
    unittest.main()
