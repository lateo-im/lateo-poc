# Ratchet state-machine workstream release-readiness record

- Review date: 2026-12-14
- Workstream issue: [#25](https://github.com/lateo-im/lateo-poc/issues/25)
- Final reviewed code `main`: `ffd8cf83e569868fb1d70b34a9e1a0b620d8b1fc`
- Implementation PR: [#22](https://github.com/lateo-im/lateo-poc/pull/22)
- Final corrective code PR: [#24](https://github.com/lateo-im/lateo-poc/pull/24)
- Verified final-code post-merge CI: [run 49261520968](https://github.com/lateo-im/lateo-poc/actions/runs/49261520968), `success`
- Release version: `poc-0.4.0`
- Release milestone: [`poc-0.4.0 — Ratchet state-machine hardening`](https://github.com/lateo-im/lateo-poc/milestone/2)
- Release issue: [#27](https://github.com/lateo-im/lateo-poc/issues/27)
- Release notes: [English notes](ratchet-state-machine-release-notes.md)

## Scope and method

This record closes the release-governance review of the ratchet state-machine
hardening workstream. It covers the descriptions and changed files of PRs #17,
#19, #20, #22, and #24; the actual implementation and corrective-test diffs;
the current design, roadmap, README, vector guide, and registry; and the
post-merge CI records. It is not a cryptographic audit or an independent
validation of the underlying primitives.

The review of PR #22 checked the real receive-side implementation, the active
`send()` diff, strict encoded-header admission, bounded pending/skipped/replay
and diagnostic-event state, terminal guards, mutation taxonomy, and vector
consumers. The canonical Git bytes of `ratchet-v1.json` retain SHA-256
`b02f0265d8fe071bf429a95c4017c5fcea975296ac3cf91dd06e9c6dce869e1e`.
All 19 retained v1 cases have identical operations, inputs, and expectations in
v2; only the old out-of-order rejection was superseded and re-recorded. The
active v2 manifest contains 27 cases, and v1 has registry/hash-integrity
consumption only.

The local Windows checkout was not used as cryptographic validation: its Python
environment lacks the pinned `oqs` dependency. No installer was triggered and
no full local test result is claimed. Clean-checkout GitHub Actions is the
canonical validation.

## Merge and CI review

| PR | Purpose | Merge commit | Post-merge CI |
| --- | --- | --- | --- |
| #17 | Initial bounded out-of-order design | `0c73a89b2c33c523adb9825ff412ccfcbc305d24` | [49015522732](https://github.com/lateo-im/lateo-poc/actions/runs/49015522732), success |
| #19 | Orchestrator amendments and Q1–Q5 decisions | `513b26d9e3993429adc25d080b27c3099660c544` | [49039704181](https://github.com/lateo-im/lateo-poc/actions/runs/49039704181), success |
| #20 | Resource accounting and terminal semantics | `0ff6a099313d0644d254c9736314eeff1739df08` | [49227667433](https://github.com/lateo-im/lateo-poc/actions/runs/49227667433), success |
| #22 | State machine, tests, vectors, registry, and design clarifications | `1cee62cc0691ba86983bfce88f0d170191dce9b1` | [49237760608](https://github.com/lateo-im/lateo-poc/actions/runs/49237760608), success |
| #24 | Real `poll()` aggregate-budget test correction | `ffd8cf83e569868fb1d70b34a9e1a0b620d8b1fc` | [49261520968](https://github.com/lateo-im/lateo-poc/actions/runs/49261520968), success |

For PR #22, CI attempt 1 stopped during apt tool installation before bootstrap
or tests. Attempt 2 completed checkout, bootstrap, the full test suite, and the
demo successfully; the failed infrastructure attempt is not treated as a test
pass. PR #24 had successful push and pull-request runs before merge, followed
by the successful post-merge run above. Its 82-test suite and end-to-end demo
are the final-code validation baseline.

## Implementation findings and resolution

The active `send()` path gained only the terminal-state entry guard. Honest
ordered traffic retains its wire bytes, events, counters, and published
expectations. The receive side now implements the approved decision table,
counter-deterministic PQ validation, conservative purity predicate,
authenticate-before-commit staging, single-use skipped keys, two-pass drain,
bounded stores, list-returning receive API, terminal desynchronization, and
idempotent abandonment.

Unknown message-header keys and non-exact hexadecimal encodings are rejected
before classification or pending admission. Diagnostic events retain their
existing fixed-template strings and use a 256-entry newest-retention ring;
logical event-material limits are distinct from interpreter-dependent Python
object overhead.

Post-merge review found one validation defect in PR #22: the aggregate-cost
test named for `poll()` used direct `receive_blob()` calls and a looser KEM
assertion. This was recorded as release-blocking in issue #23. PR #24 changed
only that test, drives one real `poll()` with `B = 2`, applies the exact
`4B + 128` KEM and approved chain/text bounds, and passed canonical CI. Issue
#23 is closed and this finding is **Resolved**.

## Limitation dispositions

### Resolved

- **State-machine implementation, terminal guards, strict structural admission,
  bounded events, vector migration, and registry:** completed by PR #22 and
  validated on its merge commit.
- **Resource-accounting and terminal-semantics ambiguities from the design
  reviews:** resolved by PR #20 and exercised by PR #22.
- **Aggregate `poll()` validation gap:** resolved by PR #24 and run 49261520968.
- **Frozen v1 inventory:** all 20 original cases have an explicit disposition;
  the archived digest and the 27-case active inventory were verified.
- **Moving-branch liboqs archive coupling:** resolved by PR #30 using the
  immutable archive for the existing pinned commit and its verified SHA-256;
  post-merge CI run 49430733562 passed with the 82-test suite and demo.

### Accepted POC limitations

- **Pre-authentication D1 desynchronization:** a party able to post a
  structurally valid forged excessive-gap envelope can terminate a session
  before authentication. This is a POC policy choice, not an inherent
  cryptographic consequence; the same attacker has relay-equivalent denial of
  service. **This policy must be reconsidered before beta.**
- **Conservative derivability and bounded stalls:** ambiguous gaps remain
  pending rather than risking a wrong derivation. Capacity deferral and pending
  overflow are explicit events, not silent state loss; a permanently unfilled
  hole can still require abandonment and a new agreement.
- **Delivery order:** out-of-order recovery returns texts in decryptability
  order, not as a globally reordered application stream.
- **Diagnostic retention:** flooding can evict older event records, while the
  ring size remains bounded.
- **Generation-rollover expiry coverage:** the POC parameters require
  sanctioned test-only store seeding for this path; honest traffic normally
  resolves such entries earlier.
- **Vector provenance and transport:** Lateo-generated vectors provide
  regression and interoperability coverage, not independent cryptographic
  proof or demonstrated interoperability with a second implementation. Fixed
  loopback ports fail rather than skip when occupied.
- **Existing POC environment limits:** Linux-only bootstrap support and the
  visible liboqs/liboqs-python compatibility warning remain accepted for the
  POC. An officially compatible release pair is still required before beta.

### Deferred to separately owned work

- **Permanent loss of DH/PQ-carrying envelopes, chain/epoch identifiers, and
  retransmission contracts:** deferred to canonical-protocol work in
  `lateo-im/lateo`; Q1 and Q2 are not reopened by this release.
- **Fresh PQ prekeys and rotation:** the next separately reviewed protocol
  workstream. The current POC still refreshes toward bundle KEM keys.
- **Strong memory zeroization:** deferred to the production-core ADR; Python
  cleanup remains best-effort reference dropping.
- **Shared protocol-vector generator:** deferred to the existing roadmap
  follow-up; the recording script remains uncommitted.
- **Ready-confirmation replay and forged OPK Merkle-path coverage:** existing
  separate follow-ups, not implicitly completed by this workstream.
- **Persistent storage, relay hardening, and production-core design:** outside
  this release workstream and unchanged by it.

## Release decision

There is no open code or test blocker in the reviewed ratchet state-machine
workstream at `ffd8cf83e569868fb1d70b34a9e1a0b620d8b1fc`. The accepted POC
limitations above must remain visible in the release notes, and the D1 policy
retains its explicit beta-reconsideration marker.

Release-gate status:

1. Documentation closeout PR #26 is merged at
   `1bd2a51449b667d9468ffa8e70443f8b9eebc989`; clean-checkout CI
   [run 49289488654](https://github.com/lateo-im/lateo-poc/actions/runs/49289488654)
   completed successfully with the 82-test suite and demo.
2. Bootstrap correction PR #30 is merged at
   `1310ebbc938a4f804e29fe3ac6bac2ff27810875`; clean-checkout CI
   [run 49430733562](https://github.com/lateo-im/lateo-poc/actions/runs/49430733562)
   completed successfully with the 82-test suite and demo.
3. The user reviewed and approved version `poc-0.4.0`, milestone 2, and
   publication of the English notes after final validation.
4. The release-finalization PR for issue #27 must merge and pass clean-checkout
   CI on its exact merge commit, including the 82-test suite and demo.
5. Only that verified merge commit may be tagged `poc-0.4.0` and published as
   the GitHub release. Do not attach obsolete archives.

The remaining accepted limitations and deferred follow-ups are unchanged by
release finalization.
