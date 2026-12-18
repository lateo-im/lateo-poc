# Lateo POC roadmap

This roadmap defines workstream order and release boundaries. GitHub issues, PRs, milestones, and CI runs remain the source of truth for live status.

## Released: `poc-0.3.0`

The test-vector and reproducibility workstream is complete and released:

- PRs #6, #11, #12, #13, and #14 are merged with green post-merge CI:
  foundational language-neutral test vectors, deterministic test-only protocol
  hooks, the idempotent environment bootstrap shared by local development and
  CI, end-to-end handshake vectors, and bidirectional ratchet vectors.
- The documentation and release-readiness review (PR #15) is merged; the
  disposition of every accumulated limitation is recorded in
  [`docs/poc-0.3.0-release-readiness.md`](docs/poc-0.3.0-release-readiness.md).
- The release is tagged `poc-0.3.0` on merge commit `2c40c0b` with English
  release notes.

## Release: `poc-0.4.0` — ratchet state-machine hardening

The ratchet state-machine workstream is implemented, reviewed, and approved for
release:

- PRs #17, #19, and #20 approved the design and its resource, terminal-state,
  and Q1–Q5 decisions in
  [`docs/ratchet-state-machine.md`](docs/ratchet-state-machine.md).
- PR #22 implemented bounded skipped-key, pending, replay, and diagnostic-event
  state; strict structural admission; out-of-order drain and terminal guards;
  and the `ratchet-v2.json` plus manifest-registry migration.
- PR #24 resolved the post-merge review finding in the aggregate `poll()` test.
  Final code commit `ffd8cf83e569868fb1d70b34a9e1a0b620d8b1fc` passed
  post-merge CI with the 82-test suite and demo.
- PR #26 merged the documentation closeout and passed post-merge CI in
  [run 49289488654](https://github.com/lateo-im/lateo-poc/actions/runs/49289488654).
- PR #30 replaced the moving-branch liboqs download with the immutable pinned
  commit archive and passed post-merge CI in
  [run 49430733562](https://github.com/lateo-im/lateo-poc/actions/runs/49430733562).
- Accumulated limitations and the release gate are recorded in
  [`docs/ratchet-state-machine-release-readiness.md`](docs/ratchet-state-machine-release-readiness.md).
  The [English release notes](docs/ratchet-state-machine-release-notes.md) and
  release publication are tracked by issue #27 under milestone `poc-0.4.0`.

The `poc-0.4.0` tag and GitHub release target the exact release-finalization
merge commit once its clean-checkout CI passes. Release finalization changes no
protocol code, tests, or vectors.

## Completed engineering work: libmceliece backend

Issue #31 and PR #32 replaced only the Classic McEliece implementation backend with pinned libmceliece, while liboqs remains responsible for sntrup761 and SLH-DSA. The non-`pc` 6960119 algorithm identifier, protocol semantics, wire bytes, test hooks, vector JSON, and fixtures remained frozen. Fresh round-trips and all three recorded McEliece decapsulations passed in the 84-test suite, and the demo completed successfully. Post-merge CI [run 49551357966](https://github.com/lateo-im/lateo-poc/actions/runs/49551357966) passed on merge commit `2fb448e554b19a34dbf0bc850d85221d35c8d052`. Canonical rationale and protocol references were merged in lateo-im/lateo#2. Upstream `mceliece-fulltest` remains an explicit beta gate; this migration has no release assignment yet.

## Next protocol work: fresh PQ prekeys

After the backend migration, design and implement fresh post-quantum prekeys, epoch rotation, and lifecycle rules required by the intended forward-secrecy design. The current POC reuses bundle KEM keys for ratchet refreshes and must not be presented as the final PQ forward-secrecy construction.

Canonical design review is tracked by `lateo-im/lateo#3`; the POC alignment and test-vector plan is documented in [`docs/fresh-pq-prekeys-alignment.md`](docs/fresh-pq-prekeys-alignment.md) under issue #35, and implementation is tracked by the blocked issue #36. No implementation may start until the canonical design and its explicit decisions are approved. Any changes to the wire format, transcript, prekey lifecycle, or profile parameters belong to the canonical protocol repository as well as the POC; no release or milestone is assigned.

## Production-core ADR

Python remains the POC and test-oracle language. Rust is a candidate for a future production core, not a predetermined choice. The ADR must evaluate available, maintained implementations of every required primitive, FFI and memory-safety boundaries, deterministic test-oracle interoperability, platform support, and the cost of reimplementing protocol state.

The future `lateo-im/lateo-core` repository is outside the POC milestone until that ADR is approved.

## Engineering follow-ups without an assigned release yet

- Adopt an officially compatible liboqs/liboqs-python release pair before the beta; the immutable-source acquisition issue was resolved by PR #30.
- Consider committing a shared protocol-vector generator if additional protocol manifests are added.
- Add negative coverage for ready-confirmation replay and forged OPK Merkle authentication paths.
- Add focused unit tests for bootstrap helpers if the bootstrap grows beyond its current scope.
- Address storage, relay hardening, traffic-analysis resistance, multi-device support, groups, and the remaining profiles only through separately approved workstreams.

## Release gate

A POC release requires:

- atomic PRs merged with green post-merge CI;
- a clean-checkout bootstrap, complete test suite, and end-to-end demo in CI;
- all accumulated limitations classified as resolved, accepted, release-blocking, or deferred;
- user-visible accepted limitations included in English release notes;
- no undisclosed test skips, compatibility warnings, or environment dependencies;
- a tag on the exact reviewed and verified commit.
