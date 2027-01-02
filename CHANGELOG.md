# Changelog

All notable changes are documented here.

## 1.5.0 · 2027-01-02
- Add opt-in local raw-inventory byte count and SHA-256 fingerprint plus fixed sanitized finding review guidance. Either flag selects report v6; default v5, classification, counts, cap and exit semantics remain unchanged.
- Reject standalone raw 128-character hexadecimal identifiers as well as existing 64-character and recognized bare digest forms in the conservative named-reference subset.
- Add synthetic unit and CLI privacy, completeness, exact-byte and deterministic report regression tests; no registry access or execution.

## 1.4.0 · 2027-01-01
- Add opt-in literal repository-prefix policy for exact names or slash-separated descendants, with strict bounded input and no policy-value or reference disclosure. Report v5 adds an aggregate policy count and one fixed failure code; default classification and exit semantics are unchanged.

## 1.3.0 — 2026-12-31

- Add optional exact-literal registry allowlist (up to 32 explicit entries) for otherwise passing digest pins; no normalization, lookups, registry access or policy value disclosure.
- Report v4 adds allowlist count and finding code with deterministic bounded ordinal findings. Ordinary classification, exit codes and offline limitations preserved.
- Add synthetic tests for literal case/port semantics, invalid values, IPv6, privacy, and composition with existing policies.

## 1.2.0 — 2026-12-30

- Add opt-in explicit registry declaration policy for otherwise passing digest pins.
- Reuse the documented registry-marker grammar without resolving or normalizing host names.
- Report schema v3 adds the policy boolean and finding code; default reference classifications remain unchanged.
- Add synthetic CLI and regression tests for literal hosts, policy precedence, composition and bounded/private output.

## 1.1.0 — 2026-12-29

- Add opt-in exact literal tagged-name digest consistency audit, grouping by digest algorithm and marking all contradictory accepted entries.
- Preserve default classifications and bounded ordinal-only findings; report schema v2 adds the policy flag and count.
- Document the offline comparison boundaries and add synthetic CLI and regression tests.

## 1.0.0 — 2026-12-28

- Initial offline reference audit for an explicit bounded versioned JSON inventory.
- Named image reference syntax checks, explicit/implicit mutable tag distinctions, missing entries and unsupported/digest-policy findings.
- SHA-256 default; opt-in OCI registered SHA-512/BLAKE3 syntax acceptance and digest-only policy.
- Deterministic, ordinal-only findings with bounded detail output; no reference text or input path in reports.
- Read-only regular-file checks, UTF-8/JSON schema validation, structural depth, byte and row caps.
- CLI/text/JSON reports and synthetic fixtures, standard-library tests, Linux/Windows CI.
- No registry resolution or content verification, runtime inspection, remediation, pulling, running, credential discovery or networking.

- Cross-platform snapshot check uses modification time consistently; POSIX change time is additionally checked only where it has that meaning.
