"""Synthetic, offline tests; no actual registry or image access."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import oci_reference_audit as tool

D256 = "a" * 64
D512 = "b" * 128
DB3 = "c" * 64
SYN = "registry.example.invalid/team/demo"
DEFAULT = tool.Policy()
REGISTERED = tool.Policy("registered")
STRICT = tool.Policy(digest_only=True)
ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "oci_reference_audit.py"


def inventory(rows):
    return json.dumps({"schema_version": 1, "images": rows}).encode("utf-8")


class ReferenceTests(unittest.TestCase):
    def assert_code(self, ref, expected, policy=DEFAULT):
        self.assertEqual(tool.classify_reference(ref, policy), expected)

    def invalid(self, refs):
        for ref in refs:
            with self.subTest(ref=ref):
                self.assert_code(ref, "INVALID_REFERENCE")

    def test_pinned_sha256(self):
        self.assert_code(SYN + "@sha256:" + D256, "PINNED")

    def test_pinned_tag(self):
        self.assert_code(SYN + ":Release_1.2-rc@sha256:" + D256, "PINNED_WITH_TAG")

    def test_digest_only_accepts_no_tag(self):
        self.assert_code(SYN + "@sha256:" + D256, "PINNED", STRICT)

    def test_digest_only_rejects_tag(self):
        self.assert_code(SYN + ":v1@sha256:" + D256, "TAG_WITH_DIGEST_NOT_ALLOWED", STRICT)

    def test_sha512_default_policy(self):
        self.assert_code(SYN + "@sha512:" + D512, "DIGEST_POLICY_VIOLATION")

    def test_sha512_registered(self):
        self.assert_code(SYN + "@sha512:" + D512, "PINNED", REGISTERED)

    def test_blake3_registered(self):
        self.assert_code(SYN + "@blake3:" + DB3, "PINNED", REGISTERED)

    def test_blake3_default_policy(self):
        self.assert_code(SYN + "@blake3:" + DB3, "DIGEST_POLICY_VIOLATION")

    def test_unsupported_digest(self):
        self.assert_code(SYN + "@imaginary:" + D256, "UNSUPPORTED_DIGEST", REGISTERED)

    def test_uppercase_algorithm_invalid(self):
        self.assert_code(SYN + "@SHA256:" + D256, "INVALID_REFERENCE")

    def test_bad_digest_lengths(self):
        for digest in ("sha256:"+"a"*63,"sha256:"+"a"*65,"sha512:"+D256,"blake3:"+D512):
            with self.subTest(digest=digest):
                self.assert_code(SYN+"@"+digest,"INVALID_REFERENCE",REGISTERED)

    def test_uppercase_and_nonhex_digest(self):
        self.invalid([SYN+"@sha256:"+"A"*64,SYN+"@sha256:"+"z"*64])

    def test_malformed_digest(self):
        self.invalid([SYN+"@"+d for d in ("","sha256","sha256:","sha256::"+D256,"sha 256:"+D256,"sha256:"+D256+"@other")])

    def test_mutable_explicit_tag(self):
        self.assert_code(SYN + ":v1.2.3", "EXPLICIT_MUTABLE_TAG")

    def test_latest_tag(self):
        self.assert_code(SYN + ":latest", "LATEST_TAG")
        self.assert_code(SYN + ":LATEST", "LATEST_TAG")

    def test_implicit_tag(self):
        self.assert_code(SYN, "IMPLICIT_TAG")

    def test_missing_reference(self):
        for ref in (None, ""):
            self.assert_code(ref, "MISSING_REFERENCE")

    def test_whitespace_not_normalized(self):
        self.invalid([" ","\n"," "+SYN,SYN+" ",SYN+"\t"])

    def test_control_characters(self):
        self.invalid([SYN+ch for ch in ("\x00","\x1b","\x7f","\r")])

    def test_unicode_and_surrogate(self):
        self.invalid(["démo","demo:\u202e","demo:\ud800"])

    def test_bare_named_references(self):
        self.assert_code("demo@sha256:"+D256, "PINNED")
        self.assert_code("team/demo@sha256:"+D256, "PINNED")

    def test_bare_image_ids(self):
        self.invalid([D256,"sha256:"+D256,"sha512:"+D512])

    def test_registry_port_not_tag(self):
        self.assert_code("registry.example.invalid:5000/team/demo","IMPLICIT_TAG")
        self.assert_code("registry.example.invalid:5000/team/demo@sha256:"+D256,"PINNED")
        self.assert_code("registry.example.invalid:5000/team/demo:stable","EXPLICIT_MUTABLE_TAG")

    def test_registry_localhost(self):
        self.assert_code("localhost:5000/demo@sha256:"+D256,"PINNED")
        self.assert_code("localhost/demo@sha256:"+D256,"PINNED")

    def test_ipv4_host_syntax(self):
        self.assert_code("192.0.2.10:5000/demo@sha256:"+D256,"PINNED")
        self.invalid(["999.0.2.10/demo"])

    def test_ipv6_host_syntax(self):
        self.assert_code("[2001:db8::1]:5000/demo@sha256:"+D256,"PINNED")
        self.assert_code("[2001:db8::1]/demo@sha256:"+D256,"PINNED")

    def test_invalid_ipv6_forms(self):
        self.invalid(["[:::]/demo","[2001:db8::1%eth0]/demo","2001:db8::1/demo","[2001:db8::1/demo","[2001:db8::1]junk/demo","[::ffff:192.0.2.1]/demo"])

    def test_invalid_port(self):
        self.invalid(["host.invalid:"+p+"/demo" for p in ("0","65536","-1","","abc","000001")])

    def test_invalid_host_label(self):
        self.invalid([h+"/demo" for h in ("-registry.invalid","registry-.invalid","reg_istry.invalid","registry..invalid","."+"a"*70)])

    def test_host_uppercase_explicit_registry(self):
        self.assert_code("REGISTRY.example.invalid/demo@sha256:"+D256,"PINNED")

    def test_repository_case_and_separators(self):
        self.assert_code("team/demo__unit-test.v1@sha256:"+D256,"PINNED")
        self.invalid(["team/Demo","Team/demo","team/demo___bad","team/demo--","team/.demo","team/demo..v1"])

    def test_invalid_name_segments(self):
        self.invalid(["/demo","team//demo","team/demo/",".","..","team/../demo","name@"])

    def test_invalid_uri_and_credential_like_inputs(self):
        self.invalid(["https://registry.example.invalid/team/demo","demo?secret=synthetic","user:pass@registry.example.invalid/demo","demo#synthetic","$"+"{SYNTHETIC}"])

    def test_tag_limits(self):
        self.assert_code("demo:"+"a"*128,"EXPLICIT_MUTABLE_TAG")
        self.invalid(["demo:"+tag for tag in ("","."+"a","-"+"a","a"*129,"bad/tag","x:y")])

    def test_name_and_reference_bounds(self):
        self.assert_code("a"*255+"@sha256:"+D256,"PINNED")
        self.invalid(["a"*256+"@sha256:"+D256,"a"*513])

    def test_digest_is_not_content_verified(self):
        self.assert_code("demo@sha256:"+"0"*64,"PINNED")

    def test_no_network_resolution(self):
        with mock.patch("socket.getaddrinfo",side_effect=AssertionError("network forbidden")), mock.patch("socket.create_connection",side_effect=AssertionError("network forbidden")):
            self.assert_code(SYN+"@sha256:"+D256,"PINNED")


class SchemaTests(unittest.TestCase):
    def invalid(self,data,code):
        with self.assertRaises(tool.InputError) as caught:
            tool.parse_inventory(data)
        self.assertEqual(caught.exception.code,code)

    def test_schema_valid(self):
        self.assertEqual(tool.parse_inventory(inventory([{"reference":SYN},{},{"reference":None}])),[SYN,None,None])

    def test_bom(self):
        self.assertEqual(tool.parse_inventory(b"\xef\xbb\xbf"+inventory([{"reference":SYN}])),[SYN])

    def test_invalid_utf8(self):
        self.invalid(b"\xff","invalid_utf8")

    def test_malformed_json(self):
        for payload in (b"",b"not JSON",b'{"schema_version":1,"images":[}',b'{"reference":"x'):
            self.invalid(payload,"invalid_json")

    def test_depth_limit(self):
        self.invalid(b"["*(tool.MAX_DEPTH+1)+b"]"*(tool.MAX_DEPTH+1),"json_depth_limit")

    def test_escaped_brackets_quotes_not_nesting(self):
        ref='demo:"[[[[[[[[[[\\\\'
        self.assertEqual(tool.parse_inventory(inventory([{"reference":ref}])),[ref])

    def test_duplicate_root_key(self):
        self.invalid(b'{"schema_version":1,"schema_version":1,"images":[{}]}',"duplicate_json_key")

    def test_duplicate_row_key(self):
        self.invalid(b'{"schema_version":1,"images":[{"reference":"demo","reference":"other"}]}',"duplicate_json_key")

    def test_wrong_version_and_root(self):
        for data in (b'[]',b'null',b'{"schema_version":true,"images":[{}]}',b'{"schema_version":2,"images":[{}]}',b'{"schema_version":1,"images":[{}],"extra":0}'):
            self.invalid(data,"invalid_schema")

    def test_wrong_row_type_or_keys(self):
        for rows in (["demo"],[None],[{"name":"demo"}],[{"reference":123}],[{"reference":False}],[{"reference":["demo"]}]):
            self.invalid(inventory(rows),"invalid_schema")

    def test_nonfinite_and_float_rejected(self):
        for value in (b"NaN",b"Infinity",b"-Infinity",b"1.0",b"1e20"):
            self.invalid(b'{"schema_version":'+value+b',"images":[{}]}',"invalid_schema")

    def test_large_integer_rejected(self):
        self.invalid(b'{"schema_version":'+b"1"*5000+b',"images":[{}]}',"invalid_schema")

    def test_empty_inventory(self):
        self.invalid(inventory([]),"empty_inventory")

    def test_entry_limit(self):
        self.invalid(inventory([{}]*(tool.MAX_ENTRIES+1)),"entry_limit")

    def test_maximum_entries(self):
        self.assertEqual(len(tool.parse_inventory(inventory([{}]*tool.MAX_ENTRIES))),tool.MAX_ENTRIES)

    def test_byte_limit(self):
        self.invalid(b" "*(tool.MAX_BYTES+1),"input_too_large")


class FileTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.path=self.root/"synthetic.json"
        self.data=inventory([{"reference":SYN}])
        self.path.write_bytes(self.data)

    def test_regular_file(self):
        self.assertEqual(tool.read_inventory_file(self.path),self.data)

    def test_read_error_sanitized(self):
        with mock.patch.object(Path,"lstat",autospec=True,side_effect=OSError("synthetic failure")):
            with self.assertRaises(tool.InputError) as caught:
                tool.read_inventory_file("synthetic.json")
        self.assertEqual(caught.exception.code,"cannot_read_input")

    def test_size_bound(self):
        with self.path.open("wb") as stream:
            stream.truncate(tool.MAX_BYTES+1)
        with self.assertRaises(tool.InputError) as caught:
            tool.read_inventory_file(self.path)
        self.assertEqual(caught.exception.code,"input_too_large")

    def test_missing_and_directory(self):
        for path,code in ((self.root/"missing","cannot_read_input"),(self.root,"not_regular_file")):
            with self.assertRaises(tool.InputError) as caught:
                tool.read_inventory_file(path)
            self.assertEqual(caught.exception.code,code)

    def test_symbolic_link_refused(self):
        link=self.root/"link.json"
        try:
            link.symlink_to(self.path)
        except (OSError,NotImplementedError):
            self.skipTest("symlink creation unavailable")
        with self.assertRaises(tool.InputError) as caught:
            tool.read_inventory_file(link)
        self.assertEqual(caught.exception.code,"not_regular_file")

    @unittest.skipUnless(hasattr(os,"mkfifo"),"FIFO not supported")
    def test_fifo_refused_without_opening(self):
        fifo=self.root/"fifo"
        os.mkfifo(fifo)
        with mock.patch("os.open",side_effect=AssertionError("must not open FIFO")):
            with self.assertRaises(tool.InputError) as caught:
                tool.read_inventory_file(fifo)
        self.assertEqual(caught.exception.code,"not_regular_file")

    def test_uri_unc_and_device_paths_refused(self):
        for path in ("https://example.invalid/file.json","//example.invalid/share/file.json",r"\\example.invalid\share\file.json",r"\\.\NUL"):
            with mock.patch("os.open",side_effect=AssertionError("must not open")):
                with self.assertRaises(tool.InputError) as caught:
                    tool.read_inventory_file(path)
            self.assertEqual(caught.exception.code,"nonlocal_or_device_path")

    def test_file_identity_changed_before_read(self):
        original=os.fstat
        def changed(fd):
            st=original(fd)
            return mock.Mock(st_mode=st.st_mode,st_dev=st.st_dev,st_ino=st.st_ino+1,st_size=st.st_size,st_mtime_ns=st.st_mtime_ns,st_ctime_ns=st.st_ctime_ns,st_file_attributes=0)
        with mock.patch("os.fstat",side_effect=changed):
            with self.assertRaises(tool.InputError) as caught:
                tool.read_inventory_file(self.path)
        self.assertEqual(caught.exception.code,"input_changed")

    def test_windows_reparse_attributes_rejected(self):
        self.assertFalse(tool._is_regular(mock.Mock(st_mode=stat.S_IFREG,st_file_attributes=0x400)))


class ReportTests(unittest.TestCase):
    def test_counts_and_policies(self):
        refs=[SYN+"@sha256:"+D256,SYN+":v1@sha256:"+D256,SYN+":v1",SYN+":latest",SYN,None,"bad ref",SYN+"@unknown:"+D256,SYN+"@sha512:"+D512]
        report=tool.audit(refs)
        self.assertEqual((report["entries"],report["passing"],report["failing"]),(9,2,7))
        self.assertEqual(sum(report["counts"].values()),9)
        self.assertEqual([f["entry"] for f in report["findings"]],list(range(3,10)))
        self.assertEqual(tool.audit(refs,REGISTERED)["passing"],3)

    def test_bounded_findings_totals(self):
        report=tool.audit(["demo"]*80,report_limit=5)
        self.assertEqual((report["failing"],len(report["findings"]),report["omitted_findings"]),(80,5,75))

    def test_no_reference_or_secret_in_report(self):
        report=tool.audit(["synthetic-secret-token!@",SYN+"@sha256:"+D256])
        for output in (json.dumps(report),tool.render_text(report)):
            self.assertNotIn("synthetic-secret-token",output)
            self.assertNotIn(SYN,output)
            self.assertNotIn(D256,output)

    def test_deterministic_report(self):
        refs=["demo:latest",None,"demo@sha256:"+D256]
        self.assertEqual(tool.audit(refs),tool.audit(refs))

    def test_invalid_policy_or_limits(self):
        with self.assertRaises(ValueError):
            tool.Policy("unrecognized")
        for limit in (0,1001,True):
            with self.assertRaises(ValueError):
                tool.audit(["demo"],report_limit=limit)
        with self.assertRaises(ValueError):
            tool.audit([])


class CLITests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.path=self.root/"synthetic-sensitive-path.json"

    def execute(self,*args):
        return subprocess.run([sys.executable,str(SCRIPT),*args],capture_output=True,text=True,timeout=15)

    def test_version(self):
        result=self.execute("--version")
        self.assertEqual(result.returncode,0)
        self.assertEqual(result.stdout.strip(),tool.VERSION)

    def test_help(self):
        result=self.execute("--help")
        self.assertEqual(result.returncode,0)
        self.assertIn("Offline",result.stdout)

    def test_passing_inventory(self):
        self.path.write_bytes(inventory([{"reference":SYN+"@sha256:"+D256}]))
        result=self.execute(str(self.path))
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn("Passing: 1",result.stdout)
        self.assertEqual(result.stderr,"")

    def test_failing_json_and_limit(self):
        self.path.write_bytes(inventory([{"reference":"demo:latest"},{"reference":"demo"},{"reference":None}]))
        result=self.execute(str(self.path),"--format","json","--report-limit","1")
        self.assertEqual(result.returncode,1)
        report=json.loads(result.stdout)
        self.assertEqual(report["failing"],3)
        self.assertEqual(report["omitted_findings"],2)
        self.assertNotIn("demo",result.stdout)
        self.assertNotIn("synthetic-sensitive-path",result.stdout)
        self.assertEqual(result.stderr,"")

    def test_policies_cli(self):
        self.path.write_bytes(inventory([{"reference":SYN+":v1@sha512:"+D512}]))
        for args, expected in (((),1),(("--digest-policy","registered"),0),(("--digest-policy","registered","--digest-only"),1)):
            result=self.execute(str(self.path),*args)
            self.assertEqual(result.returncode,expected,result.stderr)

    def test_repeated_fresh_file_cli(self):
        for _ in range(8):
            self.path.write_bytes(inventory([{"reference":SYN+"@sha256:"+D256}]))
            result=self.execute(str(self.path),"--format","json")
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(result.stdout)["passing"],1)

    def test_schema_error_sanitized(self):
        self.path.write_text('{"schema_version":1,"images":[{"synthetic-secret-value":"secret"}]}',encoding="utf-8")
        result=self.execute(str(self.path),"--format","json")
        self.assertEqual(result.returncode,2)
        self.assertEqual(result.stdout,"")
        self.assertEqual(result.stderr.strip(),"error: invalid_schema")
        self.assertNotIn("synthetic-sensitive-path",result.stderr)
        self.assertNotIn("synthetic-secret-value",result.stderr)

    def test_path_error_sanitized(self):
        result=self.execute(str(self.path))
        self.assertEqual(result.returncode,2)
        self.assertNotIn("synthetic-sensitive-path",result.stderr)
        self.assertEqual(result.stdout,"")

    def test_cli_argument_error_sanitized(self):
        result=self.execute("--synthetic-secret-argument","synthetic-secret-value")
        self.assertEqual(result.returncode,2)
        self.assertNotIn("synthetic-secret",result.stderr)

    def test_invalid_report_limit_returns_two(self):
        result=self.execute(str(self.path),"--report-limit","1001")
        self.assertEqual(result.returncode,2)
        self.assertIn("invalid_arguments",result.stderr)

    def test_synthetic_examples(self):
        passing=self.execute(str(ROOT/"examples"/"passing.json"))
        findings=self.execute(str(ROOT/"examples"/"findings.json"))
        self.assertEqual(passing.returncode,0)
        self.assertEqual(findings.returncode,1)


if __name__=="__main__":
    unittest.main()
