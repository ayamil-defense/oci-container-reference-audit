"""Synthetic offline policy tests; no registry or endpoint access."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import oci_reference_audit as tool

A="a"*64
B="b"*64
def pin(name, digest=A):
    return name+"@sha256:"+digest

class RepositoryPrefixTests(unittest.TestCase):
    def test_segment_boundary_literal_and_exact_path(self):
        p=tool.Policy(allowed_repository_prefixes=("registry.invalid:443/team", "localhost/tool"))
        for name in ("registry.invalid:443/team", "registry.invalid:443/team/app",
                     "registry.invalid:443/team/nested/app", "localhost/tool:tag"):
            with self.subTest(name=name):
                self.assertIn(tool.classify_reference(pin(name),p),tool.PASS_CODES)
        for name in ("registry.invalid:443/teamx", "registry.invalid:443/team-x/app",
                     "registry.invalid/team/app", "REGISTRY.invalid:443/team/app",
                     "team/app", "localhost/tools", "localhost/tool-extra/app"):
            with self.subTest(name=name):
                self.assertEqual(tool.classify_reference(pin(name),p),"REPOSITORY_PREFIX_NOT_ALLOWED")

    def test_strict_validation(self):
        for value in ("registry.invalid", "team/app", "registry.invalid/",
                      "registry.invalid/team/*", "registry.invalid/Team",
                      "registry.invalid/team:tag", "registry.invalid/team@sha256:"+A,
                      "https://registry.invalid/team", "registry.invalid/team/../app",
                      "", "registry.invalid:0/team"):
            with self.subTest(value=value),self.assertRaises(ValueError):
                tool.Policy(allowed_repository_prefixes=(value,))
        with self.assertRaises(ValueError):
            tool.Policy(allowed_repository_prefixes=("registry.invalid/team",)*33)

    def test_policy_precedence_and_conflict_exclusion(self):
        p=tool.Policy(consistent_tag_digests=True,require_explicit_registry=True,
                      allowed_registries=("registry.invalid",),
                      allowed_repository_prefixes=("registry.invalid/team",))
        data=[pin("registry.invalid/team/app:v"),pin("registry.invalid/team/app:v",B),
              pin("registry.invalid/other/app:v"),pin("registry.invalid/other/app:v",B),
              pin("other.invalid/team/app"),pin("team/app"),"registry.invalid/team/app:latest"]
        report=tool.audit(data,p,2)
        self.assertEqual(report["counts"]["TAG_DIGEST_CONFLICT"],2)
        self.assertEqual(report["counts"]["REPOSITORY_PREFIX_NOT_ALLOWED"],2)
        self.assertEqual(report["counts"]["REGISTRY_NOT_ALLOWED"],1)
        self.assertEqual(report["counts"]["EXPLICIT_REGISTRY_REQUIRED"],1)
        self.assertEqual(report["counts"]["LATEST_TAG"],1)
        self.assertEqual(report["omitted_findings"],5)
        self.assertNotIn("registry.invalid",json.dumps(report))
        self.assertNotIn("team/app",tool.render_text(report))
        self.assertEqual(report["policy"]["allowed_repository_prefix_count"],1)

    def test_cli_output_privacy_and_invalid_policy(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"inventory.json"
            path.write_text(json.dumps({"schema_version":1,"images":[
                {"reference":pin("registry.invalid/private-team/app")},
                {"reference":pin("registry.invalid/other-team/app")}]}))
            cmd=[sys.executable,str(Path(tool.__file__).resolve()),str(path)]
            good=subprocess.run([*cmd,"--allow-repository-prefix","registry.invalid/private-team","--format","json"],
                                capture_output=True,text=True)
            self.assertEqual(good.returncode,1,good.stderr)
            self.assertEqual(json.loads(good.stdout)["counts"]["REPOSITORY_PREFIX_NOT_ALLOWED"],1)
            for canary in ("private-team","other-team","registry.invalid",A):
                self.assertNotIn(canary,good.stdout+good.stderr)
            invalid=subprocess.run([*cmd,"--allow-repository-prefix","SECRET@host.invalid/team"],
                                   capture_output=True,text=True)
            self.assertEqual(invalid.returncode,2)
            self.assertIn("invalid_repository_prefix_allowlist",invalid.stderr)
            self.assertNotIn("SECRET",invalid.stdout+invalid.stderr)

    def test_default_legacy_classifications_and_deduplicated_policy_count(self):
        reference=pin("registry.invalid/team/app")
        self.assertEqual(tool.classify_reference(reference),"PINNED")
        r=tool.audit([reference])
        self.assertEqual(r["policy"]["allowed_repository_prefix_count"],0)
        self.assertEqual(r["counts"]["REPOSITORY_PREFIX_NOT_ALLOWED"],0)
        p=tool.Policy(allowed_repository_prefixes=("registry.invalid/team",)*2)
        self.assertEqual(tool.audit([reference],p)["policy"]["allowed_repository_prefix_count"],1)
