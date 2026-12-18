# Fresh PQ prekeys and epoch rotation — POC alignment plan

- **Status:** documentation alignment plan; no implementation is authorized.
  Revised after design-review findings; still pending explicit approval.
- **Canonical design review:** `lateo-im/lateo#3` and the bilingual proposal
  `docs/fresh-pq-prekeys.md` / `docs/fresh-pq-prekeys.en.md` in
  `lateo-im/lateo`. The proposal is pending explicit review and approval.
- **Tracking issue:** `lateo-im/lateo-poc#35` (this document).
- **Blocked implementation issue:** `lateo-im/lateo-poc#36`.
- **POC baseline:** `main` at
  `2c456b6d6437b5ae71b7306169f423e7de644c44` (six commits after tag
  `poc-0.4.0`; 84-test suite and demo green in CI run `49555919527`).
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
   immutable signed `bundle_header_v2` of each peer and in the v2 transcript;
   the responder authenticates the initiator `link_A_v2`, `bundle_header_A_v2`,
   and `ika` and rejects if `ika` is not the initiator bundle's identity DH key
   or the initiator baseline is missing; rotating prekey entries are separate
   objects and never change the transcript. The directory is untrusted
   transport, addressed per session by `peer_directory = (relay, channel, pid)`
   pinned from the verified peer link; headers are retained separately from
   entries.
5. Sender-driven epoch boundaries with message-count and local-time triggers;
   the receiver follows authenticated `ep` and never infers an epoch from its
   own clock. A future epoch within `MAX_EPOCH_SKIP = MAX_PENDING = 64` is
   admitted to bounded pending; the D1/`MAX_SKIP` counter-gap check is evaluated
   first and provides the stall exit (terminal `DESYNCHRONIZED` after
   `MAX_SKIP` messages of continued traffic); `EpochGapError` is reserved for
   epochs beyond the window without state change. The existing D1/Q5
   pre-authentication counter-gap policy and its beta marker remain unchanged in
   form, with this explicit v2 semantics change.
6. Fail-closed failure semantics: no silent fallback to bundle static keys;
   ambiguous sends enter explicit `SEND_UNCERTAIN`; timestamps are signed policy
   metadata, not freshness authority.
7. Parameters and McEliece variant are unchanged in this plan; adopting
   canonical-draft values or another variant requires explicit approval and a
   protocol-version decision. Exact profile values are `ROBUST-CANONICAL-V2`
   (`EPOCH = 50`, `T_epoch = 604800 s`, `M = 7`, `PREKEY_BATCH_SIZE = 100`) and
   `ROBUST-POC-TEST-V2` (`EPOCH = 3`, `M = 2`, no trusted time trigger,
   `PREKEY_BATCH_SIZE = 8`); each manifest declares `protocol_version` and its
   manifest schema `version` explicitly. `PREKEY_GRACE` is withdrawn: recipient
   retention is not clock-based.
8. Existing sessions never follow a rotated identity bundle; new sessions
   require a new link/fingerprint. OPK-root rotation creates a new
   `bundle_header_v2`/`fp`/link for new sessions while existing sessions keep
   their pinned transcript. New bundle/prekey objects use raw-byte CBOR, not the
   v1 hex-string header convention.
9. Chain cost and availability are explicitly bounded: `MAX_BATCH_WALK = 8`
   consecutive headers per advance, directory header retention service
   expectation 30 days / at least `MAX_BATCH_WALK` batches, and rate-limited
   idempotent republication of unused signed entries after a directory drain
   (`PREKEY_REPUBLISH_MIN_INTERVAL` proposed 60 s) without forced keygen.
10. Post-compromise security is explicitly delayed and bounded in boundaries
    (`2 * PREKEY_BATCH_SIZE` compromised advertised batches; time bound
    conditional on trusted clock/directory/sender activity); the canonical
    threat model must adopt the assumption-1 and FS/PCS reassessment after
    design approval.

## 3. Concept-to-POC mapping

No code is changed now. The table identifies where the later implementation
would land and which behavior must remain untouched.

| Canonical concept | POC area | Planned alignment (after approval) |
| --- | --- | --- |
| `pid` pairwise identity digest and `mkid` | `lateo_poc/client.py` session construction and handshake validation | Derive from the authenticated v2 bundle; pin per session; reject mismatches; no global identifier. `pk_m` equals `mkid`. |
| v2 bundle/link/transcript with `pq_prekey_baseline` | `client.py`, `crypto_core.py` | Add versioned v2 construction and `lateo/v2/` labels; `transcript_v2` includes both peers' immutable `bundle_header_v2`/`link_v2` and `ika`; responder verifies `ika` equals the initiator bundle identity DH key and rejects missing initiator baseline; keep v1 construction/vectors unchanged; reject cross-version objects. |
| Signed prekey batch header and entry CBOR objects | new module or `lateo_poc/prekeys.py`, `serialization.py` | Deterministic CBOR, exact field sets, raw bytes, domain-separated Merkle labels, composite signature over the batch header; `count` equals unique leaf count and exact profile `PREKEY_BATCH_SIZE` within `PREKEY_BATCH_MAX`; ROBUST composite signature cost 16,288 B per header. |
| Batch chain (`batch`, `prev_root`, baseline) | `prekeys.py`, `client.py`, `relay.py` | Client-side consecutive chain verification and rollback rejection; at most `MAX_BATCH_WALK = 8` headers per advance, fail closed beyond; directory retains signed headers separately from entries; counters never wrap. |
| Directory publication/fetch | `relay.py` administrative endpoints and client RPC | Add channel-scoped endpoints for signed batch headers/entries addressed by session-pinned `peer_directory = (relay, channel, pid)`; entries removed on download best-effort while headers stay for `PREKEY_BATCH_HEADER_RETENTION` (30 days) and at least `MAX_BATCH_WALK` batches; after directory drain republish identical unused signed entries (rate-limited, no forced keygen); keep JSON confined to administrative transport and existing endpoints intact; local timestamp policy is sender-side only. |
| v2 message header fields (`ep`, `batch_s`, `pk_s`, `pk_m`) | `client.py` send/receive structural validation | Exact key set and presence rules; raw-byte fields; `batch_s` present iff `ct_s`; AAD is deterministic CBOR of the header; v1 header validation unchanged; reject epoch gap >1 without state change. |
| Epoch state and sender-driven boundaries | `Session` state, `send()`, receive state machine | Add `send_ep`, `recv_ep`, epoch count/timer state, boundary prekey selection, explicit `outbound_staging` for `SEND_UNCERTAIN` with receive-side-only interposed processing and flag recomposition in both resolutions; current/next/future-epoch pending within `MAX_EPOCH_SKIP = 64`, D1 check first, `EpochGapError` only beyond the window; keep v1 send path byte-identical; new v2 schedule (see §6). |
| PQ mixing and session binding | `crypto_core.py` / `client.py` | `lateo/v2/pq-ratchet` with `sid`, `n`, `ep`, `batch_s`, `pk_s`, `pk_m`, ciphertexts; keep v1 labels and vector bytes. |
| Private prekey store and retention | new prekey store plus `Session` state | Client-only generation/storage; current + previous advertised batches plus at most `MAX_PENDING` pending-pinned retired keys per own `(pid, kem)`; delete after authenticated boundary commit; release pending references on drop; bounded by `(2*PREKEY_BATCH_SIZE + MAX_PENDING)*sk_len + metadata`. |
| Out-of-order integration | existing `Session` pending/skipped/drain state machine | Boundary messages and future epochs within `MAX_EPOCH_SKIP` may pend behind missing inputs; pending keyed by `(kem, batch_s, pk_s)` for key lookup; prekey decapsulation/derivation is allowed only in uncommitted staging before AEAD and is discarded on failure; no key/state consumed before AEAD success; existing bounds/events semantics preserved; D1 counter-gap check first; extend structural validation and accounting tests. |
| Failure taxonomy/events | error classes and bounded event ring | Add versioned prekey/epoch errors (`EpochGapError` for out-of-window only, `SendUncertainError`, `IdentityBindingError`, `PrekeyChainWalkError`, timestamp/clock variants) and fixed-template events; keep existing error behavior for replay, authentication, overflow, desynchronization; stalled lost-boundary sessions exit via D1/overflow/`abandon()`. |
| Deterministic test hooks | `tests/deterministic.py`, `ProtocolTestHooks`, fixtures | Add test-only prekey generation/ID/batch/clock providers at the client boundary; no global monkeypatch, no primitive/RNG/backend change. |
| Vectors and registry | `test-vectors/robust/`, vector consumers | Existing manifests byte-frozen; add new v2 manifests and per-`protocol_version` registry entries only in the implementation PR; each manifest declares `protocol_version` and schema `version`; existing singleton ratchet/VECTOR_FILES invariant is explicitly reviewed into one active manifest per protocol version with version-keyed consumers. |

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
  `test_exactly_one_active_ratchet_manifest` and the single `VECTOR_FILES` map
  are explicitly reviewed and changed to a per-protocol-version invariant:
  exactly one active ratchet manifest per `protocol_version` (v1
  `ratchet-v2.json`, v2 `ratchet-v3.json`), registry entries tagged with
  `protocol_version`, and version-keyed consumer maps. Existing v1 assertions
  remain valid for the v1 selection; this is not a weakening/skip of tests and
  the test change must be listed in the implementation PR body and test matrix.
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
| Baseline and discovery | Baseline of each peer in immutable `bundle_header_v2` and transcript; responder verifies initiator `link_A_v2`/bundle/`ika` and rejects mismatched `ika` or missing initiator baseline; new session starts at the peer baseline; session pins `peer_directory = (relay, channel, pid)`; sender fetches consecutive headers, at most `MAX_BATCH_WALK = 8`; missing/discontinuous/longer chain fails closed; headers retained separately from entries; tests cover initiator-side (`ika` differs from link identity, initiator baseline absent from transcript). |
| Transcript stability | Consuming/removing one-time prekey or ratchet prekey entries does not change `bundle_header_v2`, `fp`, or `transcript_v2`; tests pin byte-identical transcript across entry consumption; OPK-root rotation changes header/fp/link for new sessions but not an existing pinned transcript. |
| Epoch lifecycle and scheduling | Message-count and time triggers with injectable test clock; concrete v1 vs v2 boundary schedule (see §6); every boundary carries fresh `(batch_s, pk_s, ct_s)`; M schedule; exact `ep` monotonicity/presence rules; future epoch within `MAX_EPOCH_SKIP = 64` admitted to bounded pending, beyond rejected without state change (`EpochGapError`); reordering across two boundaries; lost boundary with messages from two or more later epochs reaches D1 `DESYNCHRONIZED`/pending overflow or explicit stall/abandon; D1 counter-gap check before epoch classification; `ep`/`n`/`batch` overflow has no wrap; sender/receiver activation; no reuse; retirement; sender stall on exhaustion; recovery with new batch. |
| Session binding | `sid`/`pid`/`ep`/`n`/`batch_s`/`pk_s`/`pk_m`/ciphertexts plus both links/bundle headers/`ika` in AAD/KDF; same prekey id in different batches disambiguated by `batch_s`; wrong/missing batch, cross-session, cross-epoch, cross-peer, cross-profile mix-and-match rejected; v1/v2 version mismatch rejected; `ika` identity binding. |
| Out-of-order/retention | Boundary delayed behind pending messages; future-epoch messages pend within window; private key retained until authenticated commit; pending lookup keyed by `(kem, batch_s, pk_s)`; third batch, pending-pinned retired batches, eviction/drop release, and hard bound `(2*PREKEY_BATCH_SIZE + MAX_PENDING)*sk_len + metadata`; late boundary after previous-batch age or clock expiry still accepted while batch retained (no `PREKEY_GRACE` deletion); drain order; expiry/unknown key errors; existing skipped-key/pending/MAX_SKIP semantics preserved in form with v2 epoch/D1 ordering. |
| Failure/replay/exhaustion | Message replay/duplicate; forged boundary with valid-looking reference (uncommitted staging decapsulation fails AEAD, key retained); prekey reference reuse; cross-session reuse; directory rollback; exhausted batch and attacker drain; directory drain triggers idempotent rate-limited republication of unused signed entries, not forced keygen; sender pause and resume; no fallback to static bundle keys; state-lost/new-agreement path; `SEND_UNCERTAIN` transitions and both resolutions (`resolve_send_confirmed()`, `resolve_send_not_sent()`); interposed receive with DH advance and with boundary message before each resolution; flag recomposition; `abandon()`/idempotence. |
| Timestamp policy | `issued_at`/`not_after` expired/future/skew; clock regression high-water; receiver clock independence (valid authenticated message not rejected and pending-needed/previous-batch key not deleted by local clock); no `PREKEY_GRACE`; expiry vs retention independence; time policy disabled uses chain/pending only. |
| Parameter domains | Invalid `EPOCH`/`M`/`T_epoch` (zero, negative, non-integer, non-profile); exact profile values recorded in manifests (`ROBUST-POC-TEST-V2` `PREKEY_BATCH_SIZE=8`); `ep`/`n`/`batch` at `2^64-1` boundaries and overflow rejection/no wrap. |
| Bounds and cost | Private prekey store ≤ `2*PREKEY_BATCH_SIZE + MAX_PENDING` keys per `(own pid, kem)` (POC `B=8`: 141,040 B per contact for sntrup761); sender state bounded; pending header adds 48 logical bytes and existing 72 KiB/4.5 MiB bounds are re-derived; aggregate contact storage linear with no protocol-global cap; KEM decapsulation bounds re-derived for sender-driven/time-shortened epochs: max 2 per direct derivation and per drain attempt, per-poll `4B+128`, worst-case drain `MAX_PENDING` lattice + `MAX_PENDING` McEliece; batch-header verification count/bytes and chain-walk bound (`MAX_BATCH_WALK=8`, 16,288 B ROBUST signature); republish rate limit; keygen amortization; event/replay/skipped stores unchanged. |
| Determinism/hooks | Test-only prekey/ID/batch/clock/nonce/KEM providers required at the boundary; no global monkeypatch; no primitive/RNG/backend modification; fresh KEM round-trips and recorded material verified. |
| Vectors/registry | All existing manifests and archived digests unchanged; new manifests consumed fully (no silent skip); each declares `protocol_version`, schema `version`, named parameter profile; registry inventory equation passes with per-protocol-version active ratchet invariant and version-keyed consumers; coexistence of multiple active ratchet manifests across protocol versions; negative categories map correctly; unknown operations fail. |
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
  The canonical draft uses 50 messages or 7 days and `M = 7`. Exact proposed
  profiles are `ROBUST-CANONICAL-V2` (`EPOCH = 50`, `T_epoch = 604800` seconds,
  `M = 7`, `PREKEY_BATCH_SIZE = 100`, `PREKEY_BATCH_MAX = 1000`) and
  `ROBUST-POC-TEST-V2` (`EPOCH = 3`, `M = 2`, no trusted time trigger,
  `PREKEY_BATCH_SIZE = 8`, `PREKEY_BATCH_MAX = 1000`). The alignment plan records
  both as distinct named profiles and does not change either. Any change to POC
  values requires explicit user approval and a protocol-version decision, plus
  new/re-recorded vectors; old manifests remain frozen.
- `PREKEY_BATCH_SIZE` is an exact profile value with protocol sanity cap
  `PREKEY_BATCH_MAX = 1000`; `count` must equal the unique leaf count and the
  profile value. Parameter domains: `EPOCH >= 1`, `M >= 1`, `T_epoch >= 1`
  second, all profile-pinned integers; counters `n`, `ep`, `batch` never wrap
  and overflow requires a new agreement/identity. Additional bounds:
  `MAX_EPOCH_SKIP = MAX_PENDING = 64`, `MAX_BATCH_WALK = 8`,
  `PREKEY_BATCH_HEADER_RETENTION` service expectation 30 days and at least the
  last `MAX_BATCH_WALK` batches, `PREKEY_REPUBLISH_MIN_INTERVAL` proposed 60
  seconds with exponential backoff; `PREKEY_GRACE` is withdrawn. The canonical
  draft's 100/20%/30-day values are open beta defaults, not ratified.
- **Time trigger and timestamp policy:** the POC has no production clock or
  persistence story. If the canonical time trigger is approved for the POC, it
  must be injected at the client boundary and tested with a deterministic test
  clock; no process-wide clock/RNG monkeypatch. `issued_at`/`not_after` are
  signed policy metadata; chain order is authoritative. The receiver never
  accepts or rejects a valid authenticated message based on its own clock and
  never deletes pending-needed keys or a previous batch by clock; there is no
  `PREKEY_GRACE` deletion. Sender-side expiry/future/skew/clock-regression policy
  uses `CLOCK_SKEW_TOLERANCE` (proposed 300 seconds) and explicit errors. If the
  POC test profile omits time policy, that must be declared in the
  profile/manifest, not hidden.
- **Classic McEliece:** keep `Classic-McEliece-6960119` non-`pc` with
  ciphertext 194 bytes, public key 1,047,319 bytes, secret key 13,948 bytes, and
  shared secret 32 bytes. Other profiles: PARANOID 8192128 non-`pc` 208 B / `pc`
  240 B; ROBUST `pc` 226 B; COMPLIANT does not use McEliece. No implicit variant
  or parameter change. The canonical prose mentioning 226–240-byte ciphertexts
  refers to `pc` variants and must be corrected in the canonical specification
  after approval, not worked around in the POC; the canonical/rationale
  correction list (including the sntrup “2–4 KB” wording and the open draft
  status of 100/20%/30 days) is in the canonical design §3.4.
- **McEliece policy and PCS:** no per-epoch fresh McEliece prekeys under the
  proposed design; the long-lived key is pinned by `mkid` and `pk_m = mkid` is
  present iff `ct_m` is present. The proposal states the delayed PCS window
  (`2 * PREKEY_BATCH_SIZE` boundaries; canonical about 10,000 messages, POC
  about 48, with time bound conditional on trusted clock/directory/sender
  activity) and requires the canonical threat model's assumption 1 and FS/PCS
  rows to be reassessed in Phase 1. If reviewers require fresh McEliece
  prekeys, this alignment plan is invalidated and a new canonical design and
  cost analysis (≈1 MB public key per epoch per direction/contact, ≈20,946 B per
  message at EPOCH=50, McEliece keygen) are required.

## 7. Dependencies and gate

No POC implementation PR may start until:

1. `lateo-im/lateo#3` design review records explicit approval or amended
   decisions for protocol v2, Q2 narrow reopening including `batch_s` and
   epoch-window/D1 semantics, McEliece policy/variant and PCS/threat-model
   reassessment, exact parameter profiles, bundle-rotation separation and
   initiator identity/baseline binding, session-pinned directory addressing,
   chain-walk/header-retention/republish bounds, retention/timestamp rules, and
   failure policy, after the revised design is re-reviewed;
2. this alignment plan (issue #35), updated with the review clarifications, is
   merged with green documentation-PR CI;
3. issue #36 is explicitly authorized and parameter/variant decisions are
   recorded.

No tag, release, or milestone is assigned to this workstream. The next
authorized action after this documentation PR is review of the canonical design.

## 8. Limitations of this alignment plan

- **Accepted POC limitation — plan only:** this is a plan, not evidence of
  implementation or validation; no code, tests, fixtures, or vectors were
  changed.
- **Deferred — canonical review dependency:** it depends on decisions in
  `lateo-im/lateo#3` that may change after review; any change requires updating
  this plan or opening follow-up issues.
- **Accepted POC limitation — private prekey retention:** bounded per own
  pairwise identity/KEM by `2*PREKEY_BATCH_SIZE + MAX_PENDING` keys (for
  sntrup761 with `B=100`, `MAX_PENDING=64`: `465,432` bytes = `352,600` for two
  advertised batches plus `112,832` for pending-pinned retired keys; POC
  `B=8`: `141,040` bytes per contact); pending-pinned retired keys are released
  on drop; there is no clock-based `PREKEY_GRACE` deletion and no protocol-global
  cap on aggregate contacts (1,000 ROBUST contacts can reach about 444 MiB
  private plus about 110 MiB public material; production budgets/eviction are
  out of scope). The POC remains in-memory with best-effort cleanup.
- **Deferred — production storage/zeroization:** persistent encrypted prekey
  storage and strong zeroization belong to the production-core/ADR workstream.
- **Accepted POC limitation — timestamp/clock:** timestamp policy is local
  metadata, not a freshness authority; the POC has no production clock or
  persistence story, receiver acceptance and retention are clock-independent,
  and `PREKEY_GRACE` is withdrawn.
- **Deferred — directory/chain/availability:** `MAX_BATCH_WALK = 8` bounds the
  header walk (up to 8 headers, each with a 16,288 B ROBUST composite signature,
  and 8 composite verifications; CPU to be benchmarked in implementation);
  directory header retention is a service expectation; directory drains are
  absorbed by idempotent rate-limited republication of unused signed entries,
  not forced keygen. Directory metadata/correlation, anti-spam, Q1
  retransmission, automatic bundle rotation, metadata minimization, and
  production-core work remain separate follow-ups.
- **Deferred — v1 initiator binding:** the same initiator identity/baseline
  gap exists in the frozen v1 handshake; its separate canonical follow-up
  `lateo-im/lateo#5` is not fixed in this workstream.
- **Accepted POC limitation — PCS window:** after recipient state compromise,
  delayed PCS is bounded in boundaries (`2*PREKEY_BATCH_SIZE`) and only
  conditionally in time; threat-model assumption 1 and FS/PCS rows must be
  updated in Phase 1 after design approval.
- **Must fix before release / gate:** no POC v2 release may occur before design
  approval, implementation PRs, and clean-checkout CI; no tag, release, or
  milestone is assigned to this workstream.
- **Resolved:** reviewer-1, reviewer-2, and reviewer-3 documentation findings
  are incorporated in this alignment plan and in the canonical design proposal
  at the reviewed heads; clean-checkout GitHub Actions remains the canonical
  validation for every later PR and no local test or demo result is claimed by
  this document.
