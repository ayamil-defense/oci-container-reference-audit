import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
import oci_reference_audit as tool

A = "a" * 64
B = "b" * 64
def ref(name, d=A):
    return name + "@sha256:" + d

class RegistryAllowlistTests(unittest.TestCase):
    def test_literal_host_and_port(self):
        p = tool.Policy(allowed_registries=("registry.example.invalid:443", "localhost"))
        self.assertEqual(tool.classify_reference(ref("registry.example.invalid:443/a"), p), "PINNED")
        self.assertEqual(tool.classify_reference(ref("localhost/a:tag"), p), "PINNED_WITH_TAG")
        for name in ("registry.example.invalid/a", "REGISTRY.example.invalid:443/a",
                     "registry.example.invalid:0443/a", "plain", "team/a", "other.example.invalid/a"):
            with self.subTest(name=name):
                self.assertEqual(tool.classify_reference(ref(name), p), "REGISTRY_NOT_ALLOWED")

    def test_ipv6_and_invalid_hosts(self):
        p = tool.Policy(allowed_registries=("[2001:db8::1]:5000",))
        self.assertEqual(tool.classify_reference(ref("[2001:db8::1]:5000/demo"), p), "PINNED")
        for invalid in ("plain", "https://example.invalid", "example.invalid:0",
                        "a/b", "user@host.invalid", "example.invalid:99999", ""):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                tool.Policy(allowed_registries=(invalid,))
        with self.assertRaises(ValueError):
            tool.Policy(allowed_registries=("allowed.invalid",) * 33)

    def test_policy_precedence_and_conflicts(self):
        policy = tool.Policy(consistent_tag_digests=True, allowed_registries=("allow.invalid",))
        data = [ref("allow.invalid/a:v"), ref("allow.invalid/a:v",B),
                ref("deny.invalid/a:v"), ref("deny.invalid/a:v",B), "allow.invalid/a:latest"]
        result = tool.audit(data, policy, 2)
        self.assertEqual(result["counts"]["TAG_DIGEST_CONFLICT"], 2)
        self.assertEqual(result["counts"]["REGISTRY_NOT_ALLOWED"], 2)
        self.assertEqual(result["counts"]["LATEST_TAG"], 1)
        self.assertEqual(result["omitted_findings"], 3)
        self.assertEqual(result["policy"]["allowed_registry_count"], 1)
        self.assertNotIn("allow.invalid", json.dumps(result))
        self.assertNotIn("deny.invalid", tool.render_text(result))

    def test_cli_and_invalid_argument_privacy(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(json.dumps({"schema_version":1,"images":[{"reference":ref("allow.invalid/a")},{"reference":ref("deny.invalid/a")}]}))
            entry = Path(tool.__file__).resolve()
            r = subprocess.run([sys.executable,str(entry),str(path),"--allow-registry","allow.invalid","--format","json"],capture_output=True,text=True)
            self.assertEqual(r.returncode,1,r.stderr)
            self.assertEqual(json.loads(r.stdout)["counts"]["REGISTRY_NOT_ALLOWED"],1)
            self.assertNotIn("allow.invalid",r.stdout+r.stderr)
            r = subprocess.run([sys.executable,str(entry),str(path),"--allow-registry","secret@host.invalid"],capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
            self.assertNotIn("secret",r.stdout+r.stderr)
