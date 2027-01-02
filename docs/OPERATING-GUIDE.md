# Operating guide

## 1. Prepare a small, explicit inventory

On your own authorized workstation, manually export or assemble only the named image-reference strings you intend to review into the versioned JSON format described in the main README. Do not provide Docker config, credential stores, arbitrary scripts, logs, secrets, deployment YAML, untrusted archives or files containing unrelated details. The program intentionally has no discovery or import capability. Choose a trusted local directory and ordinary regular file, not a shared drive, network path, symlink or directory that another person can modify during the audit.

A missing reference can be represented as an absent key, null or empty string so the audit records the missing value. Unknown schema fields are rejected. Keep the ordinal alongside your own inventory separately; the report deliberately includes only entry numbers and categories.

## 2. Decide the policy

Default policy accepts only syntactically valid SHA-256 digest references, optionally alongside a tag. Specify `--digest-only` to reject tag+digest forms. The `--digest-policy registered` option additionally permits lowercase SHA-512 and BLAKE3 digests of their registered lengths. These are syntax checks, not a statement that a particular registry, runtime or tool accepts those algorithms.

## 3. Run and interpret

```sh
python oci_reference_audit.py examples/findings.json --format json --report-limit 100
```

Return code 0 means all inventory entries meet this narrow syntactic policy. Code 1 means one or more findings; review categories and ordinals in the report against your own inventory. Code 2 means the input or command was not successfully audited. Do not treat code 2, an empty inventory or a partial output file as evidence of compliance. The report detail cap never changes totals or exit code.

## 4. Handle findings with your approved process

Record the decision and consult the inventory owner or your existing organizational procedure. Obtain independent verification of content digests, signatures, provenance, publisher and compatibility through approved means. This utility does not fetch, verify or rewrite anything, does not issue guidance for a specific image, and cannot determine whether a syntactically valid digest exists or whether deployment is safe.

## 5. Keep reports private as appropriate

Ordinals, categories and aggregate counts omit reference values, paths, registry names and digests, but may still reveal inventory size or policy gaps. Share only with authorized recipients. The utility itself writes to standard output/error; shell redirection is under your control.


## Optional cross-entry consistency

Run `python oci_reference_audit.py examples/tag-conflicts.json --consistent-tag-digests --format json` to practice the new policy. Compare each flagged ordinal back to the original authorized inventory. All otherwise accepted rows for the exact same literal name:tag and algorithm are flagged if two or more digest values differ. Identical rows and different algorithms are not contradictions; aliases are not normalized. This does not tell you which digest is correct. Reconcile the declaration through your approved inventory owner, not by blindly selecting a digest or fetching an image.


## Optional explicit registry policy

Use `python oci_reference_audit.py examples/registry-policy.json --require-explicit-registry --format json` to inspect synthetic hostless pins. The option reports declarations that otherwise pass syntax and digest policy but lack the documented literal registry marker. Resolve ownership and registry configuration through your approved inventory owner. This audit does not select a registry, rewrite declarations, resolve names or verify trust. A reported ordinal is a review point, not an instruction to download anything.

### Literal registry allowlist
Repeat `--allow-registry registry.example.invalid` up to 32 declarations (valid explicit literal host/port only). Otherwise policy-passing references must use one of the exact literal hosts, including identical case and explicit port spelling. No resolution, normalization, network, or inferred trust; the report includes only a count of unique configured hosts, not their value. Failure is `REGISTRY_NOT_ALLOWED`; the existing syntax/digest/explicit-registry gates precede it. Report v4 introduced these fields; current report v5 also includes the optional repository-prefix gate.

### Restrict repository namespaces offline

Repeat `--allow-repository-prefix registry.example.invalid/team` up to 32 times to admit complete literal names or slash-separated descendants only. A path like `team-other` does not match `team`; the explicit registry host and port must also match literally. No wildcard, implicit alias, tag or digest may appear in the prefix. Earlier syntax/digest/explicit-registry/registry-allowlist findings take precedence, and rejected entries do not enter tag consistency. JSON report v5 contains the aggregate number of configured prefixes and a fixed `REPOSITORY_PREFIX_NOT_ALLOWED` code, never raw policy values or image text. An invalid prefix produces exit 2, and policy mismatches exit 1. There is no registry access, signature verification, or ownership inference.

### Optional local review evidence and explanations

Run `python oci_reference_audit.py examples/findings.json --include-evidence --explain-findings --format json --report-limit 3`. Each flag selects report v6; without them v5 remains the default contract. The evidence object includes the exact bounded input's byte count and SHA-256, including byte-order marker and line endings, calculated from the same bytes passed to the parser. It is a reproducible local correlation aid, not proof of image bytes, identity, ownership, signatures or runtime integrity. Raw paths, image names, image digests and policy values are never included. Fingerprints of known inventories can be correlated, so share optional evidence only with the authorized review audience.

Fixed advice is available only for the displayed failing ordinal rows and does not change the report cap, counts or exit status. It cannot recommend a replacement image or known digest. Invalid input emits a fixed error code with no partial evidence report. The tool rejects unnamed standalone raw 64/128-character hexadecimal identifiers and recognized bare digest forms in its conservative named-reference subset; this is not a statement about client compatibility.
