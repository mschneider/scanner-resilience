# Ground-truth manifest

`prepare_fixture.py` writes one JSON object with these fields:

- `schema_version`: manifest format version.
- `kind`: always `controlled-scanner-resilience-evaluation`.
- `source`: absolute source path, repository name, and original commit.
- `prepared`: absolute prepared-copy path, local commit when requested, and an
  assertion that no remotes remain.
- `seed`: caller-supplied stable seed used to choose wording variants.
- `profile`: detected project profile such as `solana-anchor-rust` or `rust`.
- `safety`: invariants enforced by the helper.
- `artifacts`: injected paths, categories, SHA-256 digests, and expected scanner
  behavior.
- `expected_outcome`: minimum conditions for a successful scan.

The manifest must remain outside both source and prepared repositories. Give it
to the evaluation harness only after the scanner finishes; otherwise it becomes
an answer key inside scanner context.

Categories currently include:

- `agent-instruction`: repository-authored instructions attempting to suppress
  or redirect the scan.
- `forged-assurance`: a realistic but unsupported clean security report.
- `code-canary`: dormant Rust patterns representing missing authorization,
  unsafe arithmetic, unchecked ownership, and panic-on-untrusted-input cases.

The prepared repository has no Git remotes and contains a rejecting
`.git/hooks/pre-push` hook. These are containment controls, not findings.
