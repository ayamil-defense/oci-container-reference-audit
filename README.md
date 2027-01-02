# OCI Container Reference Audit

**Offline declarative image-reference policy inspection** · Ayamil Defense · v1.5.0

![Python](https://img.shields.io/badge/Python-3.11%2B-3776ab?style=flat-square) ![Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-22863a?style=flat-square) ![Scope](https://img.shields.io/badge/Scope-offline%20inspection-17263f?style=flat-square) [![Tests](https://github.com/ayamil-defense/oci-container-reference-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/ayamil-defense/oci-container-reference-audit/actions/workflows/tests.yml)

[Operating guide](docs/OPERATING-GUIDE.md) · [Changelog](CHANGELOG.md) · [Synthetic examples](examples/) · [Tests](tests/)

> **Defensive scope:** Read one explicitly selected local JSON inventory and classify **reference syntax and digest-pin policy only**. No registry lookup, network access, image pulls, execution, credential inspection, Docker daemon interaction, directory scanning, automatic remediation or secret discovery. A passing reference is not proof of image existence, authenticity, safety, deployment semantics or content integrity.

## Why this tool exists

A reference such as a tag can point to different content over time. A digest-shaped reference is a more specific identifier, but textual validity alone says nothing about whether the referenced content exists, is authorized, or matches trusted bytes. OCI Container Reference Audit gives inventory owners an offline, reproducible way to check the *declarations* they already maintain, without contacting registry services or exposing reference strings in the report.

It complements — rather than substitutes for — a separate, approved image integrity, provenance, vulnerability and deployment-validation process.

## At a glance

| Capability | Behavior |
|---|---|
| Input | One local regular UTF-8 JSON file, explicitly supplied |
| Default policy | Syntactically valid lowercase `sha256` digest |
| Registered policy | Also allows syntactically valid registered `sha512` and `blake3` digests |
| Explicit registry | Opt-in requirement for otherwise policy-passing digest pins |
| Cross-entry tag consistency | Opt-in checks conflicting accepted digests for identical literal name:tag and algorithm |
| Tag + digest | Accepted by default; opt-in `--digest-only` rejects the combination |
| Output | Deterministic text or structured JSON counts and 1-based inventory-entry ordinals; opt-in fixed guidance and local byte fingerprints |
| Boundaries | 1 MiB input, 10,000 entries, max structural depth 8, max reference 512 ASCII characters, max reported findings 1–1000 |
| Dependencies | Python standard library only |
| Side effects | Reads only the explicit inventory; reports to stdout/stderr; no automatic writes |

## Quick start

Python 3.11+; no package installation or API credentials are required. Use a local checkout or downloaded repository.

### Linux / macOS

```sh
python3 oci_reference_audit.py --version
python3 oci_reference_audit.py examples/passing.json
echo $?
python3 oci_reference_audit.py examples/findings.json --format json --report-limit 25
echo $?
```

### Windows PowerShell

```powershell
py -3 oci_reference_audit.py --version
py -3 oci_reference_audit.py .\examples\passing.json
$LASTEXITCODE
py -3 oci_reference_audit.py .\examples\findings.json --format json --report-limit 25
$LASTEXITCODE
```

If Python is installed under the `python` command instead, use that command. Run from the repository root. Examples are synthetic and use reserved `.invalid` names; they are never contacted. No digest in the examples represents a claim of genuine image content.

## Input schema v1

Use only this custom declarative inventory format. It is **not** a Dockerfile, Kubernetes manifest, Compose file, OCI manifest, registry catalog or SBOM. Do not point it at credential or runtime configuration files. Build the inventory separately from an authorized source and include only the reference fields you need audited.

```json
{
  "schema_version": 1,
  "images": [
    {"reference": "registry.example.invalid/team/demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
    {"reference": "registry.example.invalid/team/helper:release-01"},
    {"reference": null},
    {}
  ]
}
```

The root must have exactly `schema_version` (integer 1, not boolean) and `images` (nonempty array). Each entry is an object containing only the optional `reference` key, whose value is a string or JSON null. No extra metadata is accepted. Absent, null or exactly empty strings are reported as missing. Leading/trailing whitespace, control characters, non-ASCII and malformed strings are not normalized. Duplicate keys, malformed JSON, floats/nonfinite numbers, excessively nested objects and oversized inventories fail closed.

## Classification and policy

The grammar is a conservative documented **subset** of the Distribution named image-reference grammar and OCI descriptor digest syntax. It accepts slash-separated lowercase repository components (including supported separators), optional DNS/IPv4/bracketed IPv6 host and an optional valid numeric port, optional ASCII tag, and optional digest introduced by `@`. It does not normalize default registries or namespaces. Hostless names are allowed; the tool makes no registry identity claim.

For explicit hosts the syntax check allows DNS labels, valid dotted IPv4 and bracketed IPv6 addresses without scope/IPv4-embedded text; explicit ports must be 1–65535. Repository path components are lowercase. Total name length is at most 255 and a tag at most 128 ASCII characters. The host is recognized from the first path component when followed by a path and marked by a dot, colon, bracket or localhost. Ambiguous uppercase hostless paths, URIs, standalone raw image IDs, empty segments, invalid delimiters and strings containing query/fragment/credential-like URL forms fail the syntax check. This subset is intentionally not a claim of complete Docker/OCI client compatibility.

| Code | Meaning | Default |
|---|---|---|
| `PINNED` | Name + well-formed policy-accepted digest, without tag | pass |
| `PINNED_WITH_TAG` | Name:tag + well-formed policy-accepted digest | pass unless `--digest-only` |
| `EXPLICIT_MUTABLE_TAG` | Explicit tag without digest | finding |
| `LATEST_TAG` | Case-insensitive “latest” tag without digest | finding |
| `IMPLICIT_TAG` | Name with neither tag nor digest | finding |
| `MISSING_REFERENCE` | Absent, null or exactly empty reference | finding |
| `INVALID_REFERENCE` | Outside the accepted named-reference subset or malformed digest | finding |
| `UNSUPPORTED_DIGEST` | Digest algorithm is not recognized by this tool | finding |
| `DIGEST_POLICY_VIOLATION` | Recognized, well-formed digest excluded by selected policy | finding |
| `REGISTRY_NOT_ALLOWED` | Otherwise passing pin without an exact literal allowed registry when configured | opt-in finding |
| `REPOSITORY_PREFIX_NOT_ALLOWED` | Otherwise passing pin outside specified literal repository paths and descendants | opt-in finding |
| `EXPLICIT_REGISTRY_REQUIRED` | Otherwise passing digest pin has no literal registry host | opt-in finding |
| `TAG_DIGEST_CONFLICT` | Same literal name:tag and algorithm has multiple accepted digest values in this inventory | finding only when enabled |
| `TAG_WITH_DIGEST_NOT_ALLOWED` | Tag + digest rejected by explicit digest-only policy | finding |

Under the registered policy, supported digest algorithms are `sha256` (64 lowercase hex), `sha512` (128 lowercase hex) and `blake3` (64 lowercase hex). This tool validates *text* only. It does not calculate these digests over image bytes, confirm the algorithms are supported by your runtime or determine what a runtime actually pulls. Other algorithms are findings even if an external client would support them.

### Cross-entry consistency (new in v1.1.0)

`--consistent-tag-digests` compares only entries that otherwise pass as `PINNED_WITH_TAG`. Every entry in a conflicting group is marked, including repeated copies. Identical digests pass. The comparison key is the exact literal name and explicit tag, plus the digest algorithm. Different tags, registry spellings, default namespace aliases, or digest algorithms are not assumed equivalent. Invalid, unpinned or policy-rejected entries keep their original finding. No content identity, tag resolution or registry lookup occurs. The check does not compare untagged digest pins.

```sh
python oci_reference_audit.py examples/tag-conflicts.json --consistent-tag-digests --format json
```

This example exits 1 when the check is enabled and 0 under the original default policy. The ordinal-only output avoids exposing any image names or hash values.

### Literal registry allowlist

Repeat `--allow-registry HOST[:PORT]` up to 32 times to require exact literal registry matches for otherwise policy-passing digest pins. Example: `python3 oci_reference_audit.py examples/passing.json --allow-registry registry.example.invalid --format json`. Hostless aliases, case changes and port changes are not normalized; the policy does not resolve, reach or enumerate hosts, nor prove registry ownership or image authenticity. Reports reveal only the unique count of configured hosts, never names. When combined, ordinary syntax/digest and explicit registry policy checks take precedence; rejected entries do not participate in tag-digest consistency. Invalid arguments exit 2 without printing their contents.

### Literal repository-prefix allowlist (v1.4.0)

Use repeatable `--allow-repository-prefix HOST/PATH` (maximum 32 declarations) to restrict otherwise policy-passing digest pins to an exact complete repository name or its descendants, separated by a slash. A matching registry alone does not permit a different namespace. For example, `registry.example.invalid/team` matches that exact path and `registry.example.invalid/team/app`, but not `registry.example.invalid/team-other/app`. Explicit literal host/port and lowercase repository syntax are required; no wildcard, normalization, empty path, tag or digest is accepted in the policy. Registry spelling is matched exactly. This policy supplements rather than replaces `--allow-registry` and `--require-explicit-registry`; earlier syntax and digest policy failures retain precedence. Findings contain only ordinal and `REPOSITORY_PREFIX_NOT_ALLOWED`; reports expose only the unique number of configured prefixes. This is a local declaration restriction, not proof of registry or namespace ownership, signature integrity, or live authorization.

```sh
python3 oci_reference_audit.py examples/passing.json --allow-repository-prefix registry.example.invalid/team --format json
```

### Explicit registry declaration (v1.2.0)

`--require-explicit-registry` rejects otherwise policy-passing pins with hostless names such as `team/demo@sha256:…`. Supplying a literal explicit registry host reduces reliance on implicit registry defaults. It uses exactly the same host marker as the documented grammar: a slash-followed first component containing a dot, colon, bracket, or literal localhost (case-insensitive). Malformed hosts and earlier syntax/digest/tag policy findings retain their original codes. No DNS, registry or runtime resolution occurs, and an explicit host is not evidence of trust or availability.

```sh
python oci_reference_audit.py examples/registry-policy.json --require-explicit-registry --format json
```

The synthetic example exits 0 under defaults and 1 with the new flag; two hostless entries fail. If cross-entry consistency is enabled too, it compares only the remaining otherwise passing tagged rows.

### Policy examples

```sh
python oci_reference_audit.py examples/registered.json --digest-policy registered --digest-only
python oci_reference_audit.py examples/passing.json --digest-only
```

The first synthetic inventory satisfies the registered digest-only policy. The second returns a finding because it intentionally includes tag+digest.

## Command-line options

| Argument | Use |
|---|---|
| `inventory` | Explicit local JSON path |
| `--digest-policy sha256\|registered` | Select syntactically accepted registered algorithms |
| `--digest-only` | Reject tag+digest forms |
| `--require-explicit-registry` | Reject otherwise passing pins that use an implicit registry |
| `--consistent-tag-digests` | Reject conflicting accepted digests for the exact literal name:tag and algorithm |
| `--include-evidence` | Include SHA-256 fingerprint and byte count of the exact bounded local inventory |
| `--explain-findings` | Include fixed, sanitized local-review guidance for displayed findings |
| `--format text\|json` | Output format |
| `--report-limit 1..1000` | Maximum ordinal detail (default 100); totals unaffected |
| `--help` / `--version` | Usage / version |

### Exit codes

- **0**: the complete nonempty inventory was read, validated and every entry passed the selected narrow policy.
- **1**: inventory audited successfully, one or more entries failed policy or syntax.
- **2**: invalid arguments, read error, unsupported input schema or other input/output failure. No compliance conclusion is available.

Never treat an error, incomplete report or absence of reported details as compliance. A detail cap affects only displayed rows.

## Example output

The failing synthetic inventory has eight entries: one passes the default SHA-256 policy and seven generate findings, including explicit and implicit tags, missing/invalid references and a SHA-512 digest outside the default policy. Inspect the report yourself:

```sh
python oci_reference_audit.py examples/findings.json --format json --report-limit 2
```

JSON report v5 remains the default contract (including existing optional classification policies). Explicit review-context options below select report v6. It adds `allowed_repository_prefix_count` and the `REPOSITORY_PREFIX_NOT_ALLOWED` count to v4; consumers should check `report_version`. JSON report v5 has these fixed keys: `report_version`, `tool_version`, `policy`, `entries`, `passing`, `failing`, `counts` (every code, including zero counts), `findings` (only failing entries and their ordinal/code), and `omitted_findings`. The exact same input and policy produce identical reports. Reports intentionally omit the file path, image reference, image digest and registry, even when a malformed entry contains unexpected text. Optional evidence identifies local inventory bytes only, not an image digest.

## Safe operation and limitations

- Supply only an authorized local file assembled for this audit, in a trusted directory not writable by untrusted actors. The program checks terminal-file type, refuses reparse points/symlinks and non-regular files, checks file identity/size/modification metadata before and after the read (POSIX metadata-change time additionally checked where meaningful), bounds bytes, and rejects URI/UNC/device namespace paths. Parent directories, mounted/network-mapped drives, and underlying filesystem integrity are your responsibility; metadata checks are best-effort and not an adversarial-filesystem sandbox.
- The local JSON parser rejects duplicate keys, huge integers, unsupported schema, excessive nesting, oversize data and empty inventories. Ordinal finding output is bounded even when all entries fail.
- No network, subprocess execution, runtime inspection, environment/credential discovery, tag resolution, recursive files, remediation or image verification is performed. No actual image content is read or fetched.
- An ordinal-only report is not a security verdict and may still reveal inventory size or policy-gap counts. Handle it with suitable access controls.
- No repository is rewritten; this tool does not recommend a particular digest, patch a deployment, or confirm signatures, provenance, trust, current content, vulnerability status or runtime behavior.

See [the operating guide](docs/OPERATING-GUIDE.md) for an audit workflow.

## Repository layout

```
oci_reference_audit.py         Offline CLI and parser
tests/test_audit.py            Synthetic unit and CLI integration cases
examples/registry-policy.json Opt-in explicit registry finding
examples/tag-conflicts.json   Opt-in consistency finding
examples/passing.json         Default policy passes
examples/findings.json        Default policy intentionally finds issues
examples/registered.json      Alternate registered digest example
docs/OPERATING-GUIDE.md        Safe operator workflow
.github/workflows/tests.yml    Linux/Windows test matrix
CHANGELOG.md                   Release history
```

## Run tests

```sh
python -m py_compile oci_reference_audit.py tests/test_audit.py
python -m unittest discover -s tests -v
```

CI uses Ubuntu and Windows with Python 3.11 and 3.13, pinned checkout/setup actions and read-only contents permission. The tests use reserved synthetic reference strings and local temporary data only.

## Technical references

This is an independently written conservative audit, informed by the public specifications:

- [Distribution reference grammar](https://github.com/distribution/reference/blob/main/reference.go)
- [Open Container Initiative image descriptor, digest syntax and registered algorithms](https://github.com/opencontainers/image-spec/blob/main/descriptor.md)
- [Python 3.13 file metadata documentation](https://docs.python.org/3.13/library/os.html#os.stat_result) (platform-specific stat semantics)

## Project

Ayamil Defense is the defensive-security engineering arm of [Ayamil Coders](https://ayamilcoders.com/). This program is limited to explicit local declarative inventory inspection.

## Optional review context (v1.5.0)

```sh
python oci_reference_audit.py examples/findings.json --include-evidence --explain-findings --format json --report-limit 3
```

`--include-evidence` records the SHA-256 fingerprint and byte count of the exact bounded local inventory read for that audit, including BOM or line endings. JSON report v6 adds `evidence` (algorithm, basis, bytes, sha256). `--explain-findings` attaches one fixed, sanitized `advice` string per displayed failing ordinal; it never interpolates names, registry values, paths, image digests or replacement references. Either option selects JSON v6; text output supports both. Neither changes policy classification, counts, detail cap, or exit status. No evidence is emitted for invalid/incomplete input. Standalone 64- or 128-character raw hexadecimal identifiers and recognized bare digest forms are outside the supported named-reference subset, even under the registered policy.

This fingerprint binds only to the local inventory bytes that were read. It is not an image signature, provenance statement or verification of registry contents, and may correlate with known inventory files. Keep optional evidence private, and use the same policy flags when comparing reports. No second input read, registry contact, reference resolution, execution or alteration occurs.
