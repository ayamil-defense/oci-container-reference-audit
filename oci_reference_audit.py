#!/usr/bin/env python3
"""Strict offline audit of declarative OCI-style image reference inventory files."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import ipaddress
import json
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Sequence

VERSION = "1.5.0"
MAX_BYTES = 1 << 20
MAX_ENTRIES = 10_000
MAX_DEPTH = 8
MAX_REFERENCE_LENGTH = 512
MAX_NAME_LENGTH = 255
MAX_REPORTED_FINDINGS = 1000
DEFAULT_REPORT_LIMIT = 100

# Deliberately bounded ASCII subset of the distribution named-reference grammar.
PATH_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*", re.ASCII)
HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII)
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", re.ASCII)
PORT = re.compile(r"[0-9]{1,5}", re.ASCII)
HEX_LOWER = re.compile(r"[a-f0-9]+", re.ASCII)
DIGEST_LIKE = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[A-Za-z0-9=_-]+", re.ASCII)
BARE_IMAGE_ID = re.compile(r"(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{128}|sha256:[a-fA-F0-9]{64}|sha512:[a-fA-F0-9]{128}|blake3:[a-fA-F0-9]{64})", re.ASCII)

# Current OCI image descriptor registered algorithms: syntax only, no hashing of remote content.
REGISTERED_DIGEST_LENGTH = {"sha256": 64, "sha512": 128, "blake3": 64}
PASS_CODES = frozenset({"PINNED", "PINNED_WITH_TAG"})
CODES = (
    "PINNED",
    "PINNED_WITH_TAG",
    "EXPLICIT_MUTABLE_TAG",
    "LATEST_TAG",
    "IMPLICIT_TAG",
    "MISSING_REFERENCE",
    "INVALID_REFERENCE",
    "UNSUPPORTED_DIGEST",
    "DIGEST_POLICY_VIOLATION",
    "TAG_WITH_DIGEST_NOT_ALLOWED",
    "TAG_DIGEST_CONFLICT",
    "EXPLICIT_REGISTRY_REQUIRED",
    "REGISTRY_NOT_ALLOWED",
    "REPOSITORY_PREFIX_NOT_ALLOWED",
)


class InputError(Exception):
    """Input failures expose only a fixed internal code, never the path or raw input."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Policy:
    digest_policy: str = "sha256"
    digest_only: bool = False
    consistent_tag_digests: bool = False
    require_explicit_registry: bool = False
    allowed_registries: tuple[str, ...] = ()
    allowed_repository_prefixes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.digest_policy not in {"sha256", "registered"} or type(self.digest_only) is not bool or type(self.consistent_tag_digests) is not bool or type(self.require_explicit_registry) is not bool:
            raise ValueError("invalid policy")
        if type(self.allowed_registries) is not tuple or len(self.allowed_registries) > 32 or any(type(host) is not str or not _valid_registry(host) or not _has_explicit_registry(host + "/example") for host in self.allowed_registries):
            raise ValueError("invalid registry allowlist")
        if (type(self.allowed_repository_prefixes) is not tuple
                or len(self.allowed_repository_prefixes) > 32
                or any(type(prefix) is not str or not _valid_name(prefix)
                       or not _has_explicit_registry(prefix)
                       for prefix in self.allowed_repository_prefixes)):
            raise ValueError("invalid repository prefix allowlist")


def _is_regular(st: os.stat_result) -> bool:
    # Windows junctions and other reparse points are not accepted as input files.
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISREG(st.st_mode) and not (getattr(st, "st_file_attributes", 0) & reparse_flag)


def _identity(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def _stamp(st: os.stat_result) -> tuple[int, ...]:
    # On Windows st_ctime is creation time on current Python versions, not
    # POSIX metadata-change time; omit it consistently from the snapshot.
    if os.name == "nt":
        return st.st_size, st.st_mtime_ns
    return st.st_size, st.st_mtime_ns, st.st_ctime_ns


def read_inventory_file(path: Path | str) -> bytes:
    """Open exactly the explicit regular file and cap bytes, refusing replaced/changed inputs."""
    raw = os.fspath(path)
    if raw.startswith(("//", "\\\\")) or "://" in raw:
        raise InputError("nonlocal_or_device_path")
    path = Path(path)
    if os.name == "nt" and path.drive and not path.is_absolute():
        raise InputError("nonlocal_or_device_path")
    fd = None
    try:
        before = path.lstat()
        if not _is_regular(before):
            raise InputError("not_regular_file")
        if before.st_size > MAX_BYTES:
            raise InputError("input_too_large")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(path, flags)
        opened = os.fstat(fd)
        if (
            not _is_regular(opened)
            or _identity(before) != _identity(opened)
            or _stamp(before) != _stamp(opened)
        ):
            raise InputError("input_changed")
        if opened.st_size > MAX_BYTES:
            raise InputError("input_too_large")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        final = path.lstat()
        if len(data) > MAX_BYTES:
            raise InputError("input_too_large")
        if (
            not _is_regular(final)
            or _identity(final) != _identity(opened)
            or _stamp(opened) != _stamp(after)
            or _stamp(final) != _stamp(after)
            or len(data) != opened.st_size
        ):
            raise InputError("input_changed")
        return data
    except (OSError, ValueError, OverflowError):
        raise InputError("cannot_read_input") from None
    finally:
        if fd is not None:
            os.close(fd)


def _bounded_depth(text: str) -> None:
    """Preflight structural nesting so hostile JSON cannot exhaust parser recursion."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > MAX_DEPTH:
                raise InputError("json_depth_limit")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise InputError("invalid_json")
    if depth != 0 or in_string:
        raise InputError("invalid_json")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("duplicate_json_key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    # The only actual numeric field is schema_version=1. Disallow huge JSON integers early.
    if len(value) > 12:
        raise InputError("invalid_schema")
    return int(value)


def _reject_number(_: str) -> Any:
    raise InputError("invalid_schema")


def parse_inventory(data: bytes) -> list[str | None]:
    """Accept only {schema_version: 1, images: [{reference: string|null}...]}."""
    if len(data) > MAX_BYTES:
        raise InputError("input_too_large")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise InputError("invalid_utf8") from None
    _bounded_depth(text)
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_int=_bounded_int,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except (json.JSONDecodeError, RecursionError, ValueError):
        raise InputError("invalid_json") from None
    if type(document) is not dict or set(document) != {"schema_version", "images"}:
        raise InputError("invalid_schema")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise InputError("invalid_schema")
    images = document["images"]
    if type(images) is not list:
        raise InputError("invalid_schema")
    if len(images) > MAX_ENTRIES:
        raise InputError("entry_limit")
    if not images:
        # An empty inventory is not evidence of compliant deployment.
        raise InputError("empty_inventory")
    result: list[str | None] = []
    for row in images:
        if type(row) is not dict or set(row) - {"reference"}:
            raise InputError("invalid_schema")
        value = row.get("reference")
        if value is not None and type(value) is not str:
            raise InputError("invalid_schema")
        result.append(value)
    return result


def _valid_port(port: str) -> bool:
    return bool(PORT.fullmatch(port)) and 1 <= int(port) <= 65535


def _valid_registry(registry: str) -> bool:
    """Syntactic host and port validation only; never resolves or accesses a host."""
    if registry.startswith("["):
        end = registry.find("]")
        if end < 0:
            return False
        ip, suffix = registry[1:end], registry[end + 1 :]
        if not ip or "%" in ip or "." in ip:
            # Zone identifiers and IPv4-embedded forms are outside our conservative subset.
            return False
        try:
            ipaddress.IPv6Address(ip)
        except ValueError:
            return False
        return not suffix or (suffix.startswith(":") and _valid_port(suffix[1:]))
    host, sep, port = registry.partition(":")
    if sep and not _valid_port(port):
        return False
    if not host or len(host) > 253:
        return False
    labels = host.split(".")
    if not all(HOST_LABEL.fullmatch(label) for label in labels):
        return False
    if len(labels) == 4 and all(label.isdigit() for label in labels):
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
    return True


def _has_explicit_registry(name: str) -> bool:
    """Detect the documented literal registry marker; never resolve or normalize."""
    first, slash, _ = name.partition("/")
    return bool(slash and (
        first.lower() == "localhost" or "." in first or ":" in first or first.startswith("[")
    ))


def _valid_name(name: str) -> bool:
    if not name or len(name) > MAX_NAME_LENGTH:
        return False
    parts = name.split("/")
    if any(not part for part in parts):
        return False
    # A dot/colon/bracket or localhost on the first part explicitly marks a registry
    # when a following repository path exists. Hostless repository paths are lowercase.
    is_registry = _has_explicit_registry(name)
    if is_registry:
        if not _valid_registry(parts[0]):
            return False
        parts = parts[1:]
    return bool(parts) and all(PATH_COMPONENT.fullmatch(part) for part in parts)


def classify_reference(reference: str | None, policy: Policy = Policy()) -> str:
    """Return a fixed category; never resolve, normalize, fetch or execute a reference."""
    if reference is None or reference == "":
        return "MISSING_REFERENCE"
    if (
        type(reference) is not str
        or len(reference) > MAX_REFERENCE_LENGTH
        or not reference.isascii()
        or any(ord(ch) < 33 or ord(ch) > 126 for ch in reference)
        or BARE_IMAGE_ID.fullmatch(reference)
    ):
        return "INVALID_REFERENCE"
    named, digest_marker, digest = reference.partition("@")
    if digest_marker and (not digest or "@" in digest):
        return "INVALID_REFERENCE"
    # A colon after the final slash separates a tag. Colons in registry hosts and
    # bracketed IPv6 literals before a slash are not mistaken for tags.
    last_slash, last_colon = named.rfind("/"), named.rfind(":")
    tag = None
    if last_colon > last_slash:
        name, tag = named[:last_colon], named[last_colon + 1 :]
        if not TAG.fullmatch(tag):
            return "INVALID_REFERENCE"
    else:
        name = named
    if not _valid_name(name):
        return "INVALID_REFERENCE"
    # A digest-looking identifier without @ has no repository/layer distinction.
    if not digest_marker and tag and name.lower() in REGISTERED_DIGEST_LENGTH and "/" not in name:
        return "INVALID_REFERENCE"
    if not digest_marker:
        if tag is None:
            return "IMPLICIT_TAG"
        return "LATEST_TAG" if tag.lower() == "latest" else "EXPLICIT_MUTABLE_TAG"
    if not DIGEST_LIKE.fullmatch(digest):
        return "INVALID_REFERENCE"
    algorithm, value = digest.split(":", 1)
    if algorithm.lower() in REGISTERED_DIGEST_LENGTH and algorithm not in REGISTERED_DIGEST_LENGTH:
        return "INVALID_REFERENCE"
    if algorithm not in REGISTERED_DIGEST_LENGTH:
        return "UNSUPPORTED_DIGEST"
    if len(value) != REGISTERED_DIGEST_LENGTH[algorithm] or not HEX_LOWER.fullmatch(value):
        return "INVALID_REFERENCE"
    if policy.digest_policy == "sha256" and algorithm != "sha256":
        return "DIGEST_POLICY_VIOLATION"
    if policy.digest_only and tag is not None:
        return "TAG_WITH_DIGEST_NOT_ALLOWED"
    if policy.require_explicit_registry and not _has_explicit_registry(name):
        return "EXPLICIT_REGISTRY_REQUIRED"
    if policy.allowed_registries and (not _has_explicit_registry(name) or name.partition("/")[0] not in policy.allowed_registries):
        return "REGISTRY_NOT_ALLOWED"
    # Require a literal complete path or a descendant separated by a slash.
    # No aliasing, wildcard, host normalization, or lookup.
    if policy.allowed_repository_prefixes and not any(
        name == prefix or name.startswith(prefix + "/")
        for prefix in policy.allowed_repository_prefixes
    ):
        return "REPOSITORY_PREFIX_NOT_ALLOWED"
    return "PINNED_WITH_TAG" if tag is not None else "PINNED"


def audit(references: Sequence[str | None], policy: Policy = Policy(), report_limit: int = DEFAULT_REPORT_LIMIT) -> dict[str, Any]:
    """Return deterministic counts and bounded ordinal-only findings."""
    if type(report_limit) is not int or not 1 <= report_limit <= MAX_REPORTED_FINDINGS:
        raise ValueError("invalid report limit")
    if not 1 <= len(references) <= MAX_ENTRIES:
        raise ValueError("invalid reference count")
    # Compare only previously passing named, explicitly tagged references.
    # Scope is exact literal name:tag and the same digest algorithm; no aliases.
    classifications = [classify_reference(reference, policy) for reference in references]
    if policy.consistent_tag_digests:
        first_values: dict[tuple[str, str], str] = {}
        conflicts: set[tuple[str, str]] = set()
        tagged: list[tuple[int, tuple[str, str]]] = []
        for offset, (reference, code) in enumerate(zip(references, classifications)):
            if code != "PINNED_WITH_TAG" or reference is None:
                continue
            named, digest = reference.split("@", 1)
            algorithm, value = digest.split(":", 1)
            key = (named, algorithm)
            prior = first_values.setdefault(key, value)
            if prior != value:
                conflicts.add(key)
            tagged.append((offset, key))
        for offset, key in tagged:
            if key in conflicts:
                classifications[offset] = "TAG_DIGEST_CONFLICT"

    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    failed = 0
    for ordinal, code in enumerate(classifications, 1):
        counts[code] += 1
        if code not in PASS_CODES:
            failed += 1
            if len(findings) < report_limit:
                findings.append({"entry": ordinal, "code": code})
    return {
        "report_version": 5,
        "tool_version": VERSION,
        "policy": {"digest_policy": policy.digest_policy, "digest_only": policy.digest_only,
                   "consistent_tag_digests": policy.consistent_tag_digests,
                   "require_explicit_registry": policy.require_explicit_registry,
                   "allowed_registry_count": len(set(policy.allowed_registries)),
                   "allowed_repository_prefix_count": len(set(policy.allowed_repository_prefixes))},
        "entries": len(references),
        "passing": len(references) - failed,
        "failing": failed,
        "counts": {code: counts[code] for code in CODES},
        "findings": findings,
        "omitted_findings": failed - len(findings),
    }


def render_text(report: dict[str, Any]) -> str:
    policy = report["policy"]
    lines = [
        "OCI Container Reference Audit " + VERSION,
        "Policy: " + policy["digest_policy"] + ("; digest-only" if policy["digest_only"] else "; tag+digest accepted")
        + ("; consistent tag digests" if policy["consistent_tag_digests"] else "")
        + ("; explicit registry required" if policy["require_explicit_registry"] else "")
        + (f"; literal registry allowlist ({policy['allowed_registry_count']} entries)" if policy["allowed_registry_count"] else "")
        + (f"; literal repository prefix allowlist ({policy['allowed_repository_prefix_count']} entries)"
           if policy["allowed_repository_prefix_count"] else ""),
        f"Entries: {report['entries']}  Passing: {report['passing']}  Failing: {report['failing']}",
    ]
    for code in CODES:
        lines.append(f"  {code}: {report['counts'][code]}")
    if report["findings"]:
        lines.append("Findings (1-based inventory entries, no reference text):")
        lines.extend(f"  entry {row['entry']}: {row['code']}" +
                     (f" — {row['advice']}" if "advice" in row else "")
                     for row in report["findings"])
    if "evidence" in report:
        evidence = report["evidence"]
        lines.append(f"Local inventory bytes: {evidence['bytes']}; SHA-256: {evidence['sha256']}")
    if report["omitted_findings"]:
        lines.append(f"Additional findings omitted: {report['omitted_findings']}")
    lines.append("Offline syntax and policy audit only; content, identity and runtime behavior are not verified.")
    return "\n".join(lines)


# Fixed, local-only review guidance. No reference, path, selected policy value or
# suggested replacement digest is interpolated into these messages.
FINDING_ADVICE = {
    "EXPLICIT_MUTABLE_TAG": "Review the approved immutable reference with the inventory owner.",
    "LATEST_TAG": "Review the use of a mutable latest tag.",
    "IMPLICIT_TAG": "Review the omitted tag or digest declaration.",
    "MISSING_REFERENCE": "Supply the intended reference through your approved inventory process.",
    "INVALID_REFERENCE": "Review the literal name, separators, tag and digest syntax.",
    "UNSUPPORTED_DIGEST": "Review the digest algorithm against the documented accepted subset.",
    "DIGEST_POLICY_VIOLATION": "Review whether the selected digest algorithm is permitted by policy.",
    "TAG_WITH_DIGEST_NOT_ALLOWED": "Review the tag alongside the digest under the digest-only policy.",
    "TAG_DIGEST_CONFLICT": "Reconcile conflicting literal declarations using approved provenance evidence.",
    "EXPLICIT_REGISTRY_REQUIRED": "Review the missing literal registry declaration.",
    "REGISTRY_NOT_ALLOWED": "Review the reference against the configured literal registry policy.",
    "REPOSITORY_PREFIX_NOT_ALLOWED": "Review the reference against the configured literal repository prefix policy.",
}


def include_review_context(report: dict[str, Any], data: bytes, *,
                           evidence: bool = False, explain: bool = False) -> dict[str, Any]:
    """Attach optional bounded context to a complete local audit; no second read."""
    if not evidence and not explain:
        return report
    result = dict(report, report_version=6)
    if evidence:
        result["evidence"] = {"algorithm": "sha256", "basis": "raw_local_inventory_bytes",
                              "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    if explain:
        result["findings"] = [dict(row, advice=FINDING_ADVICE[row["code"]])
                              for row in report["findings"]]
    return result


class QuietParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse normally interpolates offending arguments; do not leak them.
        self.exit(2, "error: invalid_arguments; use --help\n")


def _report_limit(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,4}", value, re.ASCII):
        raise argparse.ArgumentTypeError("invalid limit")
    limit = int(value)
    if not 1 <= limit <= MAX_REPORTED_FINDINGS:
        raise argparse.ArgumentTypeError("invalid limit")
    return limit


def main(argv: Sequence[str] | None = None) -> int:
    parser = QuietParser(
        prog="oci-reference-audit",
        allow_abbrev=False,
        description="Offline syntax and digest-policy audit of one explicit local JSON inventory. No registry access.",
    )
    parser.add_argument("inventory", help="explicit local JSON inventory file")
    parser.add_argument("--digest-policy", choices=("sha256", "registered"), default="sha256", help="accepted registered digest algorithms")
    parser.add_argument("--digest-only", action="store_true", help="disallow tag+digest references")
    parser.add_argument("--consistent-tag-digests", action="store_true",
                        help="reject conflicting accepted digests for the exact same explicit name:tag and algorithm")
    parser.add_argument("--require-explicit-registry", action="store_true",
                        help="reject otherwise policy-passing digest pins without a literal registry host")
    parser.add_argument("--allow-registry", action="append", default=[], metavar="HOST[:PORT]",
                        help="only permit passing pins for these exact literal registry hosts; repeat up to 32 times")
    parser.add_argument("--allow-repository-prefix", action="append", default=[], metavar="HOST/PATH",
                        help="require one literal repository path or descendant; repeat up to 32 times")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="report format")
    parser.add_argument("--report-limit", type=_report_limit, default=DEFAULT_REPORT_LIMIT, help="max ordinal findings, 1–1000 (default 100)")
    parser.add_argument("--include-evidence", action="store_true",
                        help="include local inventory byte count and SHA-256 fingerprint")
    parser.add_argument("--explain-findings", action="store_true",
                        help="include fixed local review guidance for each displayed finding")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        policy = Policy(args.digest_policy, args.digest_only, args.consistent_tag_digests,
                        args.require_explicit_registry, tuple(args.allow_registry),
                        tuple(args.allow_repository_prefix))
    except ValueError as exc:
        # Both messages originate in Policy's fixed validators, never raw CLI strings.
        print("error: invalid_repository_prefix_allowlist" if str(exc) == "invalid repository prefix allowlist"
              else "error: invalid_registry_allowlist", file=sys.stderr)
        return 2
    try:
        data = read_inventory_file(args.inventory)
        refs = parse_inventory(data)
        report = include_review_context(audit(refs, policy, args.report_limit), data,
                                        evidence=args.include_evidence, explain=args.explain_findings)
    except InputError as exc:
        print("error: " + exc.code, file=sys.stderr)
        return 2
    try:
        if args.format == "json":
            print(json.dumps(report, ensure_ascii=True, indent=2))
        else:
            print(render_text(report))
    except (BrokenPipeError, OSError):
        # Do not include output paths or raw OS error details.
        return 2
    return 1 if report["failing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
