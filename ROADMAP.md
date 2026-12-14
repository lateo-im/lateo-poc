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

## Implemented: ratchet state-machine hardening

The ratchet state-machine workstream is implemented and reviewed:

- PRs #17, #19, and #20 approved the design and its resource, terminal-state,
  and Q1–Q5 decisions in
  [`docs/ratchet-state-machine.md`](docs/ratchet-state-machine.md).
- PR #22 implemented bounded skipped-key, pending, replay, and diagnostic-event
  state; strict structural admission; out-of-order drain and terminal guards;
  and the `ratchet-v2.json` plus manifest-registry migration.
- PR #24 resolved the post-merge review finding in the aggregate `poll()` test.
  Final code commit `ffd8cf83e569868fb1d70b34a9e1a0b620d8b1fc` passed
  post-merge CI with the 82-test suite and demo.
- Accumulated limitations and the release gate are recorded in
  [`docs/ratchet-state-machine-release-readiness.md`](docs/ratchet-state-machine-release-readiness.md);
  the [English release notes](docs/ratchet-state-machine-release-notes.md)
  remain a draft.

The release version and milestone are undecided. Before any user-approved tag,
the documentation closeout must merge and CI must pass on the exact resulting
release-candidate commit. No release or tag is implied by this status.

## Subsequent protocol work: fresh PQ prekeys

Design and implement fresh post-quantum prekeys, epoch rotation, and lifecycle rules required by the intended forward-secrecy design. The current POC reuses bundle KEM keys for ratchet refreshes and must not be presented as the final PQ forward-secrecy construction.

This workstream requires explicit protocol design review before implementation. Any changes to the wire format, transcript, prekey lifecycle, or profile parameters belong to the canonical protocol repository as well as the POC.

## Production-core ADR

Python remains the POC and test-oracle language. Rust is a candidate for a future production core, not a predetermined choice. The ADR must evaluate available, maintained implementations of every required primitive, FFI and memory-safety boundaries, deterministic test-oracle interoperability, platform support, and the cost of reimplementing protocol state.

The future `lateo-im/lateo-core` repository is outside the POC milestone until that ADR is approved.

## Engineering follow-ups without an assigned release yet

- Replace the liboqs moving-branch archive coupling with a reproducible immutable-source strategy and adopt an officially compatible liboqs/liboqs-python release pair before the beta.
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
