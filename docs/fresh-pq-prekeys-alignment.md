# Fresh PQ prekeys and epoch rotation — POC alignment plan

- **Status:** documentation alignment plan; no implementation is authorized.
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
2. Narrow reopening of Q2: `ep` on every v2 message and `pk_s`/`pk_m` prekey
   identifiers in the authenticated header and KDF. Q1 (retransmission
   contract) remains deferred.
3. Fresh one-time ratchet prekeys for the lattice KEM (ROBUST: sntrup761);
   Classic McEliece remains a long-lived signed bundle key pinned by `mkid`.
4. Signed, hash-chained prekey batches with a baseline committed in the v2
   bundle/transcript; the directory is untrusted transport.
5. Sender-driven epoch boundaries with message-count and local-time triggers;
   the receiver follows authenticated `ep`, not its own clock.
6. Fail-closed failure semantics: no silent fallback to bundle static keys.
7. Parameters and McEliece variant are unchanged in this plan; adopting canonical
   values or another variant requires explicit approval and a protocol-version
   decision.
8. Existing sessions never follow a rotated identity bundle; new sessions
   require a new link/fingerprint. New bundle/prekey objects use raw-byte CBOR,
   not the v1 hex-string header convention.

## 3. Concept-to-POC mapping

No code is changed now. The table identifies where the later implementation
would land and which behavior must remain untouched.

| Canonical concept | POC area | Planned alignment (after approval) |
| --- | --- | --- |
| `pid` pairwise identity digest and `mkid` | `lateo_poc/client.py` session construction and handshake validation | Derive from the authenticated v2 bundle; pin per session; reject mismatches; no global identifier. |
| v2 bundle/link/transcript with `pq_prekey_baseline` | `client.py`, `crypto_core.py` | Add versioned v2 construction and `lateo/v2/` labels; keep v1 construction and vectors unchanged; reject cross-version objects. |
| Signed prekey batch header and entry CBOR objects | new module or `lateo_poc/prekeys.py`, `serialization.py` | Deterministic CBOR, exact field sets, raw bytes, domain-separated Merkle labels, composite signature over the batch header. |
| Batch chain (`batch`, `prev_root`, baseline) | `prekeys.py`, `client.py`, `relay.py` | Client-side chain verification and rollback rejection; directory only serves signed objects. |
| Directory publication/fetch | `relay.py` administrative endpoints and client RPC | Add channel-scoped endpoints for signed batch headers/entries; keep JSON confined to administrative transport and existing endpoints intact. |
| v2 message header fields (`ep`, `pk_s`, `pk_m`) | `client.py` send/receive structural validation | Exact key set and presence rules; raw-byte fields; AAD is deterministic CBOR of the header; v1 header validation unchanged. |
| Epoch state and sender-driven boundaries | `Session` state, `send()`, receive state machine | Add `send_ep`, `recv_ep`, epoch count/timer state, boundary prekey selection; keep v1 send path byte-identical. |
| PQ mixing and session binding | `crypto_core.py` / `client.py` | `lateo/v2/pq-ratchet` with `sid`, `n`, `ep`, `pk_s`, `pk_m`, ciphertexts; keep v1 labels and vector bytes. |
| Private prekey store and retention | new prekey store plus `Session` state | Client-only generation/storage; current + previous batch retention; pending-referenced keys; delete after authenticated boundary commit; bounded accounting. |
| Out-of-order integration | existing `Session` pending/skipped/drain state machine | Boundary messages may pend behind missing inputs; no prekey-derived staging before authentication; existing bounds/events semantics preserved; extend structural validation and accounting tests. |
| Failure taxonomy/events | error classes and bounded event ring | Add versioned prekey/epoch errors and fixed-template events; keep existing error behavior for replay, authentication, overflow, desynchronization. |
| Deterministic test hooks | `tests/deterministic.py`, `ProtocolTestHooks`, fixtures | Add test-only prekey generation/ID/batch/clock providers at the client boundary; no global monkeypatch, no primitive/RNG/backend change. |
| Vectors and registry | `test-vectors/robust/`, vector consumers | Existing manifests byte-frozen; add new v2 manifests and registry entries only in the implementation PR; update consumers explicitly. |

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
  files, provisionally `pq-prekey-batch-v1.json`, `handshake-v2.json`, and
  `ratchet-v3.json`. Each records protocol version, profile, parameter profile
  (`EPOCH`, time window, `M`), provenance, and the public test-only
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
   chain verification, signature/Merkle helpers, directory endpoints, v2
   bundle/link/transcript, version rejection; tests for object validation and
   chain rollback.
2. **Epoch state and lifecycle:** sender epoch state (count/timer), prekey
   selection/consumption, receiver lookup/staging/commit/retention, pending
   integration, out-of-order retention, failure taxonomy/events; unit and
   property-style tests.
3. **Integration and vectors:** end-to-end v2 handshake/ratchet through the real
   relay, deterministic hooks/fixtures, new vector recording and consumers,
   registry update, demo/README/roadmap documentation; full clean-checkout CI.
4. **No parameter/variant change without a separate decision:** any adoption of
   canonical `EPOCH`/`T_epoch`/`M` or variant changes requires explicit user
   approval and a protocol-version decision, plus new vectors.

### 5.2 Test matrix

| Area | Required coverage |
| --- | --- |
| v2 serialization | Deterministic CBOR encoding of batches/entries/headers; exact keys; wrong lengths/profile/alg/pid/kem; unknown version/field rejection; raw-byte semantics. |
| Batch authentication | Composite signature verification with peer identity keys; domain separation from OPK Merkle tree; bad signature/path/root; duplicate id; conflicting batch; prev-root chain; rollback below baseline or verified head. |
| Baseline and discovery | Baseline in v2 bundle/transcript; new session starts there; sender fetches consecutive headers; discontinuity fails closed; directory withholding/exhaustion only affects availability. |
| Epoch lifecycle | Message-count and time triggers with injectable test clock; every boundary carries fresh prekey; M schedule; exact `ep` monotonicity/presence rules; sender/receiver activation; no reuse; retirement; sender stall on exhaustion; recovery with new batch. |
| Session binding | `sid`/`pid`/`ep`/`n`/`pk_s`/`pk_m`/ciphertexts in AAD/KDF; cross-session, cross-epoch, cross-peer, cross-profile mix-and-match rejected; v1/v2 version mismatch rejected. |
| Out-of-order/retention | Boundary delayed behind pending messages; future-epoch messages pend; private key retained until authenticated commit; drain order; expiry/unknown key errors; existing skipped-key/pending/MAX_SKIP semantics unchanged. |
| Failure/replay/exhaustion | Message replay/duplicate; forged boundary with valid-looking id (AEAD fails, key retained); prekey id reuse; cross-session reuse; directory rollback; exhausted batch and attacker drain; sender pause and resume; no fallback to static bundle keys; state-lost/new-agreement path. |
| Bounds and cost | Private prekey store ≤ two batches per KEM plus pending references; sender state bounded; pending entry accounting with v2 fields still within the stated limits; KEM decapsulation counts per epoch/poll unchanged in form; keygen amortization; event/replay/skipped stores unchanged. |
| Determinism/hooks | Test-only prekey/ID/clock/nonce/KEM providers required at the boundary; no global monkeypatch; no primitive/RNG/backend modification; fresh KEM round-trips and recorded material verified. |
| Vectors/registry | All existing manifests and archived digests unchanged; new manifests consumed fully (no silent skip); registry inventory equation passes; negative categories map correctly; unknown operations fail. |
| Clean-checkout CI | Bootstrap, full test suite, and end-to-end demo on GitHub Actions with the documented `LD_LIBRARY_PATH`; local runs are not claimed as canonical validation. |

## 6. Parameters and Classic McEliece variant

- **Parameters:** the POC remains at `EPOCH = 3`, `M = 2` until a separate
  explicit decision. The canonical draft uses 50 messages or 7 days and
  `M = 7`. The alignment plan records both as distinct named parameter profiles;
  it does not change either. Any change to the POC values requires explicit user
  approval and a protocol-version decision, plus re-recorded/new vectors; old
  manifests remain frozen.
- **Time trigger:** the POC has no production clock or persistence story. If the
  canonical time trigger is approved for the POC, it must be injected at the
  client boundary and tested with a deterministic test clock; no process-wide
  clock/RNG monkeypatch. If the POC test profile omits the time trigger, that
  must be declared in the profile/manifest, not hidden.
- **Classic McEliece:** keep `Classic-McEliece-6960119` non-`pc` with
  ciphertext 194 bytes, public key 1,047,319 bytes, secret key 13,948 bytes, and
  shared secret 32 bytes. No implicit variant or parameter change. The
  canonical prose mentioning 226–240-byte ciphertexts refers to `pc` variants
  and must be corrected in the canonical specification after approval, not
  worked around in the POC.
- **McEliece policy:** no per-epoch fresh McEliece prekeys under the proposed
  design; the long-lived key is pinned by `mkid`. If reviewers require fresh
  McEliece prekeys, this alignment plan is invalidated and a new canonical
  design and cost analysis are required.

## 7. Dependencies and gate

No POC implementation PR may start until:

1. `lateo-im/lateo#3` design review records explicit approval or amended
   decisions for protocol v2, Q2 narrow reopening, McEliece policy/variant,
   parameter profiles, bundle-rotation separation, directory/retention
   defaults, and failure policy;
2. this alignment plan (issue #35) is merged with green documentation-PR CI;
3. issue #36 is explicitly authorized and parameter/variant decisions are
   recorded.

No tag, release, or milestone is assigned to this workstream. The next
authorized action after this documentation PR is review of the canonical design.

## 8. Limitations of this alignment plan

- It is a plan, not evidence of implementation or validation; no code, tests,
  fixtures, or vectors were changed.
- It depends on decisions that may change after canonical review; any change
  requires updating this plan or opening follow-up issues.
- The POC remains in-memory with best-effort cleanup; persistent encrypted
  prekey storage and strong zeroization are outside its scope.
- Directory availability/metadata, anti-spam, Q1 retransmission, automatic
  bundle rotation, and production-core work remain separate follow-ups.
- Clean-checkout GitHub Actions is the canonical validation for every later PR;
  no local test or demo result is claimed by this document.
