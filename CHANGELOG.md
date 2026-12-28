# Changelog

All notable changes are documented here.

## 1.0.0 — 2026-12-28

- Initial offline reference audit for an explicit bounded versioned JSON inventory.
- Named image reference syntax checks, explicit/implicit mutable tag distinctions, missing entries and unsupported/digest-policy findings.
- SHA-256 default; opt-in OCI registered SHA-512/BLAKE3 syntax acceptance and digest-only policy.
- Deterministic, ordinal-only findings with bounded detail output; no reference text or input path in reports.
- Read-only regular-file checks, UTF-8/JSON schema validation, structural depth, byte and row caps.
- CLI/text/JSON reports and synthetic fixtures, standard-library tests, Linux/Windows CI.
- No registry resolution or content verification, runtime inspection, remediation, pulling, running, credential discovery or networking.

- Cross-platform snapshot check uses modification time consistently; POSIX change time is additionally checked only where it has that meaning.
