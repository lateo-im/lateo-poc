# `poc-0.3.0` release-readiness record

- Review date: 2026-12-13
- Reviewed `main`: `1b7fd7c7762ac86d20c849d5f10748bd19966fff`
- Final code PR: [#14](https://github.com/lateo-im/lateo-poc/pull/14)
- Verified post-merge CI: [run 49009562656](https://github.com/lateo-im/lateo-poc/actions/runs/49009562656), `success`

## Scope and method

This review covers PR descriptions #6, #11, #12, #13, and #14, their changed-file lists and merge states, the current README, the CI workflow, and accumulated follow-ups. It is a documentation and release-governance review, not a cryptographic audit.

All five PRs are merged. The GitHub API reports successful post-merge CI runs at their respective merge commits. Anonymous retrieval of the raw CI log archive returned HTTP 403, so this record verifies workflow conclusions but does not claim a fresh independent inspection of console output. The historical test counts below are the counts reported by each PR author; the current PR #14 description and README report 38 tests.

## PR description review

### PR #6 — Foundational Test Vectors

Merge commit: `c6b1976fea956dbcd3212f4c30e16ae4ca539136`; post-merge CI: success.

The description is consistent with the changed files: seven versioned foundational manifests, vector consumers, tests, and documentation; no production package files changed. The reported 19 tests and 40 vectors are historical validation claims for that revision.

Editorial finding: the body uses `Compatibility` instead of `Design notes` and has no `Limitations and follow-up` section. It predates the current PR contract. No retroactive rewrite is required. The current vector documentation already states the central limitation: Lateo-generated vectors support regression and interoperability testing but do not independently prove cryptographic correctness.

### PR #11 — Add deterministic test hooks for protocol randomness

Merge commit: `683cdea9087b7e1f440642732e95a459d7e8cf0c`; post-merge CI: success.

The required sections are present and the description matches the changed files. Production providers retain secure randomness; deterministic providers and public fixtures are test-only. The reported 21 tests are historical validation for that revision.

Follow-up disposition:

- The lack of published handshake and ratchet manifests was addressed by PR #13 and PR #14. The internal fixture remains intentionally internal and is not a stable interchange format.
- Liboqs-dependent verification of recorded material remains an accepted POC limitation.
- Reuse of recorded PQ keypairs remains an explicitly documented fixture simplification, not a production configuration.

### PR #12 — Add idempotent POC environment bootstrap

Merge commit: `aae55e05cb6441451863f5c0e7ec74d888627c2b`; post-merge CI: success.

The required sections are present and the description matches the changed files: `bootstrap.py`, CI, README, and `.gitignore`; production code and tests were untouched. The earlier limitation “GitHub Actions itself not run” is resolved by the successful post-merge CI run.

Follow-up disposition for `poc-0.3.0`:

- Linux-only support is an accepted POC limitation.
- Strict `--check` semantics are accepted and documented.
- End-to-end CI coverage of the bootstrap is sufficient for this POC release; focused helper tests are deferred unless the script grows.
- The moving-branch archive coupling and generated-archive checksum behavior fail closed and are accepted for this POC release. They must be revisited with an immutable-source strategy before the beta; they are not silent fallback behavior.
- The liboqs-python unpinned on-demand installer hazard is explicitly documented. The bootstrap never imports `oqs`, and CI exports `LD_LIBRARY_PATH` before tests and the demo. This is accepted for the POC, with a compatible pinned release pair and stronger runtime protection required before the beta.

### PR #13 — Add end-to-end handshake test vectors

Merge commit: `20a8424665c9cfc335fc7aeeef2c1654a8c1fdfd`; post-merge CI: success.

The required sections are present and the description matches the changed files. The reported 30 tests are historical validation for that revision. The four positive stages and four negative cases, fixed loopback URL, deterministic hooks, and recorded-material exhaustion guard are reflected in the current test and vector documentation.

Editorial finding: one passage groups `identity.slh` under “KEM public keys”. SLH-DSA is a signature key, not a KEM key. The terminology is corrected in the current vector README; no protocol behavior changed.

Follow-up disposition:

- Manifest size, shared recorded keypairs, fixed loopback port, and liboqs-dependent replay checks are accepted POC limitations.
- The uncommitted scenario generator is deferred until further protocol manifests justify a shared tool.
- Ready-confirmation replay and forged OPK Merkle-path coverage require separately owned follow-up work after `poc-0.3.0`; they were not completed implicitly by PR #14.

### PR #14 — Add bidirectional ratchet test vectors

Merge commit: `1b7fd7c7762ac86d20c849d5f10748bd19966fff`; post-merge CI: success.

The required sections are present and the description matches the changed files. The reported 38 tests are historical validation for that revision and match the current README. Seven messages per direction, four DH ratchet points, the scheduled PQ refreshes, and replay/out-of-order rejection coverage are documented in the manifest guide.

Editorial findings: `Commands and validations actually executed` duplicates material already in `Validation`, and a generator command contains a local workstation path. These do not invalidate the technical record. Preserve the merged description as history; future PR descriptions should keep command reporting within `Validation` and omit local paths.

The environment note records one accidental `import oqs` without `LD_LIBRARY_PATH`, which triggered the known on-demand installer before being stopped. The note says no `~/_oqs` directory remained and subsequent commands used the documented library path. This does not change merged code or CI, but it confirms why the installer hazard must remain visible in release documentation.

Follow-up disposition:

- Cross-manifest McEliece key de-duplication, manifest size, and the fixed loopback port are accepted POC limitations.
- The uncommitted generator is deferred with the handshake generator decision.
- Skipped keys, out-of-order recovery, and `MAX_SKIP` belong to the next state-machine workstream.
- Lateo-generated vectors still do not demonstrate interoperability with a second independent implementation or independent cryptographic correctness.

## README review and corrections

The documentation PR associated with this record makes the following corrections:

- removes the stale recommendation to add handshake vectors that now exist;
- replaces the changelog-like reference to the old JSON deviation with a description of current behavior;
- clarifies that the liboqs checksum belongs to the `refs/heads/main` archive, not the commit-URL archive;
- makes the README consistently Italian while preserving the English vector-format guide;
- fixes capitalization and removes a time-sensitive maintenance claim that is unnecessary for the pinned dependency documentation;
- distinguishes signature public keys from KEM public keys in the vector guide;
- links the durable working agreement, roadmap, and this release-readiness record.

The dependency versions in the README match `requirements.txt` and `bootstrap.py`. The CI workflow runs the shared bootstrap, the complete unittest suite, and the demo. No algorithm, profile, protocol, fixture, or test change is part of this documentation review.

## Release decision

There is no open code or protocol blocker for `poc-0.3.0` in the reviewed material. The moving-branch pin and liboqs-python installer hazard are accepted POC limitations, not concealed ones, and must be named in the release notes. They remain beta-blocking engineering follow-ups.

Before creating the tag:

1. Merge the documentation PR containing the working agreement, roadmap, README corrections, and this record.
2. Confirm that the post-merge CI run is successful on the exact release candidate commit.
3. Publish English release notes covering deterministic hooks, the idempotent bootstrap, foundational/handshake/ratchet vectors, validation, and accepted POC limitations.
4. Tag that exact commit as `poc-0.3.0`; do not attach ZIP archives from pre-CBOR or pre-test-vector snapshots.

The next implementation workstream begins only after the release: skipped keys, `MAX_SKIP`, out-of-order recovery, and bounded state, followed by separately reviewed fresh-PQ-prekey protocol work.
