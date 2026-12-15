# Fresh PQ prekeys and epoch rotation — POC alignment plan

- **Status:** documentation alignment plan; no implementation is authorized.
  Revised after design-review findings; still pending explicit approval.
- **Canonical design review:** `lateo-im/lateo#3` and the bilingual proposal
  `docs/fresh-pq-prekeys.md` / `docs/fresh-pq-prekeys.en.md` in
  `lateo-im/lateo`. The proposal is pending explicit review and approval.
- **Tracking issue:** `lateo-im/lateo-poc#35` (this document).
- **Blocked implementation issue:** `lateo-im/lateo-poc#36`.
- **POC baseline:** `main` at
  `2c456b6d6437b5ae71b7306169f423e7de644c44` (`poc-0.4.0` line; 84-test suite
  and demo green in CI run `49555919527`).
- **Scope:** documentation only. This plan changes no production code, tests,
  fixtures, manifests, registry entries, parameters, or native backends.

## 1. Purpose and non-goals

The POC currently refreshes the ratchet by encapsulating to the bundle KEM
keys (`payload.spk.sntrup` and `payload.mceliece`). That demonstrates
post-quantum renewal inside the chain but does not implement the intended
forward-secrecy construction with fresh prekeys. This document maps the proposed
canonical design to the POC so that, after explicit approval, implementation
can proceed through atomic issues and PRs without changing v1 behavior or
published vectors by accident.

Out of scope until explicit approval and a separate implementation issue:

- any code, test, fixture, vector, manifest-registry, or dependency change;
- changing `EPOCH = 3` or `M = 2`, or adopting the canonical 50 messages/7 days
  and `M = 7`;
- changing Classic McEliece 6960119 non-`pc` or its 194-byte ciphertext;
- changing v1 wire formats, transcripts, test hooks, or archived vectors;
- creating tags, releases, milestones, or release notes.

## 2. Canonical decisions this plan depends on

The POC alignment waits for the explicit review decisions in the canonical
proposal (§10 of that document). In particular:

1. Protocol v2 with `v = 2` and `lateo/v2/` domain labels; v1 remains frozen.
2. Narrow reopening of Q2: `ep` on every v2 message and `batch_s`/`pk_s`/`pk_m`
   prekey references in the authenticated header and KDF. Prekey identifiers are
   batch-local, so the pair `(batch_s, pk_s)` is the unambiguous reference. Q1
   (retransmission contract) remains deferred.
3. Fresh one-time ratchet prekeys for the lattice KEM (ROBUST: sntrup761);
   Classic McEliece remains a long-lived signed bundle key pinned by `mkid`;
   `pk_m` is always present iff `ct_m` is present and equals `mkid`.
4. Signed, hash-chained prekey batches with a baseline committed in the
   immutable signed `bundle_header_v2` and in the v2 transcript; rotating
   prekey entries are separate objects and never change the transcript. The
   directory is untrusted transport.
5. Sender-driven epoch boundaries with message-count and local-time triggers;
   the receiver follows authenticated `ep` and never infers an epoch from its
   own clock. A structural epoch gap larger than one is rejected without state
   change (`EpochGapError`), not desynchronized; the existing D1/Q5
   pre-authentication counter-gap policy and its beta marker remain unchanged.
6. Fail-closed failure semantics: no silent fallback to bundle static keys;
   ambiguous sends enter explicit `SEND_UNCERTAIN`; timestamps are signed policy
   metadata, not freshness authority.
7. Parameters and McEliece variant are unchanged in this plan; adopting canonical
   values or another variant requires explicit approval and a protocol-version
   decision. Proposed profile names are `ROBUST-CANONICAL-V2` and
   `ROBUST-POC-TEST-V2`; each manifest declares `protocol_version` and its
   manifest schema `version` explicitly.
8. Existing sessions never follow a rotated identity bundle; new sessions
   require a new link/fingerprint. New bundle/prekey objects use raw-byte CBOR,
   not the v1 hex-string header convention.

## 3. Concept-to-POC mapping

No code is changed now. The table identifies where the later implementation
would land and which behavior must remain untouched.

| Canonical concept | POC area | Planned alignment (after approval) |
| --- | --- | --- |
| `pid` pairwise identity digest and `mkid` | `lateo_poc/client.py` session construction and handshake validation | Derive from the authenticated v2 bundle; pin per session; reject mismatches; no global identifier. `pk_m` equals `mkid`. |
| v2 bundle/link/transcript with `pq_prekey_baseline` | `client.py`, `crypto_core.py` | Add versioned v2 construction and `lateo/v2/` labels; `transcript_v2` hashes the immutable `bundle_header_v2` only; keep v1 construction and vectors unchanged; reject cross-version objects. |
| Signed prekey batch header and entry CBOR objects | new module or `lateo_poc/prekeys.py`, `serialization.py` | Deterministic CBOR, exact field sets, raw bytes, domain-separated Merkle labels, composite signature over the batch header; `count` equals unique leaf count and exact profile `PREKEY_BATCH_SIZE` within `PREKEY_BATCH_MAX`. |
| Batch chain (`batch`, `prev_root`, baseline) | `prekeys.py`, `client.py`, `relay.py` | Client-side chain verification and rollback rejection; directory only serves signed objects; counters never wrap. |
| Directory publication/fetch | `relay.py` administrative endpoints and client RPC | Add channel-scoped endpoints for signed batch headers/entries; keep JSON confined to administrative transport and existing endpoints intact; local timestamp policy is sender-side only. |
| v2 message header fields (`ep`, `batch_s`, `pk_s`, `pk_m`) | `client.py` send/receive structural validation | Exact key set and presence rules; raw-byte fields; `batch_s` present iff `ct_s`; AAD is deterministic CBOR of the header; v1 header validation unchanged; reject epoch gap >1 without state change. |
| Epoch state and sender-driven boundaries | `Session` state, `send()`, receive state machine | Add `send_ep`, `recv_ep`, epoch count/timer state, boundary prekey selection, `SEND_UNCERTAIN` resolution; keep v1 send path byte-identical; new v2 schedule (see §6). |
| PQ mixing and session binding | `crypto_core.py` / `client.py` | `lateo/v2/pq-ratchet` with `sid`, `n`, `ep`, `batch_s`, `pk_s`, `pk_m`, ciphertexts; keep v1 labels and vector bytes. |
| Private prekey store and retention | new prekey store plus `Session` state | Client-only generation/storage; current + previous advertised batches plus at most `MAX_PENDING` pending-pinned retired keys per own `(pid, kem)`; delete after authenticated boundary commit; release pending references on drop; bounded by `(2*PREKEY_BATCH_SIZE + MAX_PENDING)*sk_len + metadata`. |
| Out-of-order integration | existing `Session` pending/skipped/drain state machine | Boundary messages may pend behind missing inputs; pending keyed by `(kem, batch_s, pk_s)`; no prekey-derived staging before authentication; existing bounds/events semantics preserved; extend structural validation and accounting tests. |
| Failure taxonomy/events | error classes and bounded event ring | Add versioned prekey/epoch errors (`EpochGapError`, `SendUncertainError`, timestamp/clock variants) and fixed-template events; keep existing error behavior for replay, authentication, overflow, desynchronization. |
| Deterministic test hooks | `tests/deterministic.py`, `ProtocolTestHooks`, fixtures | Add test-only prekey generation/ID/batch/clock providers at the client boundary; no global monkeypatch, no primitive/RNG/backend change. |
| Vectors and registry | `test-vectors/robust/`, vector consumers | Existing manifests byte-frozen; add new v2 manifests and registry entries only in the implementation PR; each manifest declares `protocol_version` and schema `version`; update consumers explicitly. |

## 4. Coexistence and versioning in the POC

- **v1 frozen.** Existing v1 sessions, links, bundles, headers, transcripts,
  labels, manifests, and archived digest checks remain unchanged. The
  `ratchet-v2.json` and `handshake-v1.json` manifests are not edited.
- **v2 opt-in.** During implementation, v2 paths are explicitly selected by
  protocol version in the link/bundle/session. There is no silent in-session
  upgrade or downgrade. A v1 session finishes under v1 rules; continued
  conversation on v2 requires a new agreement through a v2 link/bundle.
- **Dual-path validation.** The test suite must keep all v1 consumers passing
  and add v2 consumers. No existing test may be weakened, skipped, or rewritten
  to accommodate v2; new behavior gets new tests/manifests.
- **Vector plan (provisional names):** new manifests separate from existing
  files, provisionally `prekey-batch-v1.json`, `handshake-v2.json`, and
  `ratchet-v3.json`. Filenames are component-scoped manifest revisions, not
  protocol versions: each manifest MUST declare `protocol_version: 2`, manifest
  schema `version`, profile, named parameter profile (`ROBUST-CANONICAL-V2` or
  `ROBUST-POC-TEST-V2` with exact values), provenance, and the public test-only
  secret-material notice. Final manifest schema/name decisions belong to the
  implementation PR; no existing manifest or archived digest changes.
- **Registry:** the implementation PR updates the registry inventory equation
  and adds the new manifests; existing active manifests remain untouched unless
  an explicit reviewed disposition archives them with preserved digests.
- **Test hooks:** new hooks stay test-only and outside the production package
  where applicable; deterministic material is public and marked test-only;
  recorded KEM material and fresh round-trip checks follow the existing
  libmceliece/liboqs separation and bootstrap.

## 5. Proposed implementation and test plan (blocked)

### 5.1 Implementation slices (issue #36, after approval)

1. **v2 protocol objects and directory:** deterministic CBOR objects, batch
   `count`/chain verification, timestamp fields, signature/Merkle helpers,
   directory endpoints, v2 bundle/link/transcript with immutable
   `bundle_header_v2`, version rejection; tests for object validation and chain
   rollback.
2. **Epoch state and lifecycle:** sender epoch state (count/timer), prekey
   selection/consumption with `(batch, id)`, `SEND_UNCERTAIN` resolution,
   receiver lookup/staging/commit/retention state machine, pending integration,
   out-of-order retention, epoch-gap/timestamp/overflow handling, failure
   taxonomy/events; unit and property-style tests.
3. **Integration and vectors:** end-to-end v2 handshake/ratchet through the real
   relay, deterministic hooks/fixtures, new vector recording and consumers,
   registry update, demo/README/roadmap documentation; full clean-checkout CI.
4. **No parameter/variant change without a separate decision:** any adoption of
   canonical `EPOCH`/`T_epoch`/`M` or variant changes requires explicit user
   approval and a protocol-version decision, plus new vectors.

### 5.2 Test matrix

| Area | Required coverage |
| --- | --- |
| v2 serialization | Deterministic CBOR encoding of batches/entries/headers; exact keys; wrong lengths/profile/alg/pid/kem; `batch_s` presence iff `ct_s`; `pk_m = mkid` presence iff `ct_m`; unknown version/field rejection; raw-byte semantics; `not_after >= issued_at`. |
| Batch authentication and count | Composite signature verification with peer identity keys; domain separation from OPK Merkle tree; bad signature/path/root; duplicate id within a batch; conflicting batch; prev-root chain; rollback below baseline or verified head; `count` exact/min/max and equality with unique leaf count; POC reduced exact profile; invalid `count`/`PREKEY_BATCH_MAX`. |
| Baseline and discovery | Baseline in immutable `bundle_header_v2` and transcript; new session starts there; sender fetches consecutive headers; discontinuity fails closed; directory withholding/exhaustion only affects availability. |
| Transcript stability | Consuming/removing one-time prekey or ratchet prekey entries does not change `bundle_header_v2`, `fp`, or `transcript_v2`; tests pin byte-identical transcript across entry consumption. |
| Epoch lifecycle and scheduling | Message-count and time triggers with injectable test clock; concrete v1 vs v2 boundary schedule (see §6); every boundary carries fresh `(batch_s, pk_s, ct_s)`; M schedule; exact `ep` monotonicity/presence rules; epoch gap >1 rejected without state change; `ep`/`n`/`batch` overflow has no wrap; sender/receiver activation; no reuse; retirement; sender stall on exhaustion; recovery with new batch. |
| Session binding | `sid`/`pid`/`ep`/`n`/`batch_s`/`pk_s`/`pk_m`/ciphertexts in AAD/KDF; same prekey id in different batches disambiguated by `batch_s`; wrong/missing batch, cross-session, cross-epoch, cross-peer, cross-profile mix-and-match rejected; v1/v2 version mismatch rejected. |
| Out-of-order/retention | Boundary delayed behind pending messages; future-epoch messages pend; private key retained until authenticated commit; pending lookup keyed by `(kem, batch_s, pk_s)`; third batch during grace, pending-pinned retired batches, eviction/drop release, and hard bound `(2*PREKEY_BATCH_SIZE + MAX_PENDING)*sk_len + metadata`; drain order; expiry/unknown key errors; existing skipped-key/pending/MAX_SKIP semantics unchanged. |
| Failure/replay/exhaustion | Message replay/duplicate; forged boundary with valid-looking reference (AEAD fails, key retained); prekey reference reuse; cross-session reuse; directory rollback; exhausted batch and attacker drain; sender pause and resume; no fallback to static bundle keys; state-lost/new-agreement path; `SEND_UNCERTAIN` transitions and both resolutions (`resolve_send_confirmed()`, `resolve_send_not_sent()`); ambiguous-send precedence; `abandon()`/idempotence. |
| Timestamp policy | `issued_at`/`not_after` expired/future/skew; clock regression high-water; receiver clock independence (valid authenticated message not rejected and pending-needed key not deleted by local clock); expiry vs retention independence; time policy disabled uses chain/pending only. |
| Parameter domains | Invalid `EPOCH`/`M`/`T_epoch` (zero, negative, non-integer, non-profile); profile values recorded in manifests; `ep`/`n`/`batch` at `2^64-1` boundaries and overflow rejection/no wrap. |
| Bounds and cost | Private prekey store ≤ `2*PREKEY_BATCH_SIZE + MAX_PENDING` keys per `(own pid, kem)`; sender state bounded; pending header adds 48 logical bytes and existing 72 KiB/4.5 MiB bounds are re-derived; aggregate contact storage linear; KEM decapsulation counts per epoch/poll unchanged in form; keygen amortization; event/replay/skipped stores unchanged. |
| Determinism/hooks | Test-only prekey/ID/batch/clock/nonce/KEM providers required at the boundary; no global monkeypatch; no primitive/RNG/backend modification; fresh KEM round-trips and recorded material verified. |
| Vectors/registry | All existing manifests and archived digests unchanged; new manifests consumed fully (no silent skip); each declares `protocol_version`, schema `version`, named parameter profile; registry inventory equation passes; negative categories map correctly; unknown operations fail. |
| Clean-checkout CI | Bootstrap, full test suite, and end-to-end demo on GitHub Actions with the documented `LD_LIBRARY_PATH`; local runs are not claimed as canonical validation. |

## 6. Parameters, scheduling, and Classic McEliece variant

### 6.1 Required scheduling change from v1 to v2

The v2 canonical design deliberately changes where the PQ refresh is attached,
and the POC implementation must migrate explicitly:

- **v1 (current POC code):** the refresh is attached to the message whose
  counter is a multiple of `EPOCH` (`n % EPOCH == 0`). With POC `EPOCH = 3`,
  `M = 2`, sntrup761 ciphertexts appear on messages 3, 6, 9, ... and the
  McEliece refresh appears on messages 6, 12, ... (`n % (EPOCH*M) == 0`).
  There is no `ep`, `batch_s`, or prekey reference on the wire.
- **v2 (proposed):** epoch 0 covers the first `EPOCH` messages (messages 1–3
  with POC `EPOCH = 3`). The sender opens epoch 1 on the next send after the
  trigger (after `EPOCH` messages in the epoch or after `T_epoch`), so the
  first message of each new epoch carries the fresh prekey fields. With POC
  parameters, message 4 opens epoch 1 with `batch_s`, `pk_s`, `ct_s`; message 7
  opens epoch 2 and, because `M = 2` and `ep % M == 0`, also carries
  `pk_m`/`ct_m`. Non-boundary messages carry none of those fields.
- **Compatibility:** v1 send/receive paths and vectors remain byte-identical and
  frozen; v2 gets new manifests and new tests. Tests must assert which message
  carries the PQ fields before and after the boundary, that the boundary is at
  the first message of the new epoch, and that no PQ field leaks onto a
  non-boundary message.

### 6.2 Parameters

- The POC remains at `EPOCH = 3`, `M = 2` until a separate explicit decision.
  The canonical draft uses 50 messages or 7 days and `M = 7`. Proposed profile
  names are `ROBUST-CANONICAL-V2` (`EPOCH = 50`, `T_epoch = 7 days`, `M = 7`)
  and `ROBUST-POC-TEST-V2` (`EPOCH = 3`, `M = 2`, no trusted time trigger until
  clock policy is approved). The alignment plan records both as distinct named
  parameter profiles and does not change either. Any change to POC values
  requires explicit user approval and a protocol-version decision, plus
  new/re-recorded vectors; old manifests remain frozen.
- `PREKEY_BATCH_SIZE` is an exact profile value (production default 100; POC
  test profile declares its exact smaller value), with protocol sanity cap
  `PREKEY_BATCH_MAX = 1000`; `count` must equal the unique leaf count and the
  profile value. Parameter domains: `EPOCH >= 1`, `M >= 1`, `T_epoch >= 1`
  second, all profile-pinned integers; counters `n`, `ep`, `batch` never wrap
  and overflow requires a new agreement/identity.
- **Time trigger and timestamp policy:** the POC has no production clock or
  persistence story. If the canonical time trigger is approved for the POC, it
  must be injected at the client boundary and tested with a deterministic test
  clock; no process-wide clock/RNG monkeypatch. `issued_at`/`not_after` are
  signed policy metadata; chain order is authoritative. The receiver never
  accepts or rejects a valid authenticated message based on its own clock and
  never deletes pending-needed keys by clock. Sender-side expiry/future/skew/
  clock-regression policy uses `CLOCK_SKEW_TOLERANCE` (proposed 300 seconds) and
  explicit errors; the optional `PREKEY_GRACE` local cap applies only to the
  previous advertised batch within the two-batch limit. If the POC test profile
  omits time policy, that must be declared in the profile/manifest, not hidden.
- **Classic McEliece:** keep `Classic-McEliece-6960119` non-`pc` with
  ciphertext 194 bytes, public key 1,047,319 bytes, secret key 13,948 bytes, and
  shared secret 32 bytes. No implicit variant or parameter change. The
  canonical prose mentioning 226–240-byte ciphertexts refers to `pc` variants
  and must be corrected in the canonical specification after approval, not
  worked around in the POC.
- **McEliece policy:** no per-epoch fresh McEliece prekeys under the proposed
  design; the long-lived key is pinned by `mkid` and `pk_m = mkid` is present
  iff `ct_m` is present. If reviewers require fresh McEliece prekeys, this
  alignment plan is invalidated and a new canonical design and cost analysis
  are required.

## 7. Dependencies and gate

No POC implementation PR may start until:

1. `lateo-im/lateo#3` design review records explicit approval or amended
   decisions for protocol v2, Q2 narrow reopening including `batch_s`,
   McEliece policy/variant, parameter profiles, bundle-rotation separation,
   directory/retention/timestamp rules, and failure policy, after the revised
   design is re-reviewed;
2. this alignment plan (issue #35), updated with the review clarifications, is
   merged with green documentation-PR CI;
3. issue #36 is explicitly authorized and parameter/variant decisions are
   recorded.

No tag, release, or milestone is assigned to this workstream. The next
authorized action after this documentation PR is review of the canonical design.

## 8. Limitations of this alignment plan

- It is a plan, not evidence of implementation or validation; no code, tests,
  fixtures, or vectors were changed.
- It depends on decisions that may change after canonical review; any change
  requires updating this plan or opening follow-up issues.
- Private prekey retention is bounded per own pairwise identity/KEM by
  `2*PREKEY_BATCH_SIZE + MAX_PENDING` keys (for sntrup761 with `B=100`,
  `MAX_PENDING=64`: `465,432` bytes = `352,600` for two advertised batches plus
  `112,832` for pending-pinned retired keys); pending-pinned retired keys are
  released on drop, and the optional 7-day local cap (`PREKEY_GRACE`) applies
  only to the previous advertised batch within the two-batch limit, never
  retaining a third batch.
  The POC remains in-memory with best-effort cleanup; persistent encrypted
  prekey storage and strong zeroization are outside its scope.
- Timestamp policy is local-policy metadata, not a freshness authority; the
  POC has no production clock/persistence story, and receiver acceptance is
  clock-independent.
- Directory availability/metadata, anti-spam, Q1 retransmission, automatic
  bundle rotation, and production-core work remain separate follow-ups.
- Clean-checkout GitHub Actions is the canonical validation for every later PR;
  no local test or demo result is claimed by this document.
