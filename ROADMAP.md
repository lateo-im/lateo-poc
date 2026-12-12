# Lateo POC roadmap

This roadmap defines workstream order and release boundaries. GitHub issues, PRs, milestones, and CI runs remain the source of truth for live status.

## Current milestone: `poc-0.3.0`

The test-vector and reproducibility workstream is code-complete. The following PRs are merged and their post-merge CI runs are green:

- PR #6: foundational language-neutral test vectors;
- PR #11: deterministic, test-only protocol hooks;
- PR #12: idempotent environment bootstrap shared by local development and CI;
- PR #13: end-to-end handshake vectors;
- PR #14: bidirectional ratchet vectors.

The remaining milestone work is release governance rather than new protocol functionality:

1. Merge the documentation and release-readiness review.
2. Verify CI on the final documentation merge commit.
3. Confirm the disposition of every accumulated limitation in [`docs/poc-0.3.0-release-readiness.md`](docs/poc-0.3.0-release-readiness.md).
4. Publish English release notes and tag the verified merge commit as `poc-0.3.0`.

## Proposed next workstream: ratchet state-machine hardening

After `poc-0.3.0`, transform the simplified ratchet into a bounded state machine that supports:

- skipped message keys;
- an explicit `MAX_SKIP` policy;
- out-of-order delivery and recovery after losses;
- bounded replay and skipped-key storage;
- regression and protocol vectors for the new behavior.

The current handshake and ordered-ratchet vectors are the regression baseline. They must be extended deliberately, not weakened to make the new state machine compatible with the old limitations.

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
