# Bounded skipped-key and out-of-order ratchet semantics — design

- Status: approved with orchestrator amendments; revised after the orchestrator
  review of merged PR #19; implementation-clarified in the state-machine
  implementation PR (issue #21), which records the two mandatory
  clarifications of that issue.
- Baseline: `main` at `0c73a89` (this design merged as PR #17 from baseline
  `2c40c0b`, `poc-0.3.0`); this revision is written against `main` at
  `513b26d` (PR #19).
- Canonical reference: `lateo-im/lateo` `docs/protocol.en.md` §8 (message ratchet,
  `MAX_SKIP = 1000` per chain, new agreement after desynchronization).
- Tracking issue: #16, amended per the orchestrator review in #18. This document
  is design-only: it changes no production code, wire structures, tests, or
  published vector expectations.

Amendment (issue #18): this revision applies the orchestrator decisions on
questions Q1–Q5 and the required corrections. The wire format is retained and
recovery changes are deferred canonical-protocol work (§15, §19); accumulated
skipped-key capacity rejection is explicit, defers the candidate to the
pending store, and mutates nothing (§6); `receive_blob()` returns a sequence
of texts with `poll()` flattening the results (§12); the desync-forcing
analysis is restated as a documented POC policy limitation marked for beta
reconsideration (§14); the purity predicate is proved by a counting upper
bound rather than a one-to-one claim (§3.3); aggregate drain cost is budgeted
(§7.3); an archived-manifest registry with an immutability hash is added to
the vector migration plan (§17); and `S` is the existing `send_n` counter,
not a new variable (§4.2).

Revision (orchestrator review of PR #19): this documentation-only follow-up
corrects the remaining internal inconsistencies found in review, without
reopening any Q1–Q5 decision and without changing algorithms, parameters,
wire structures, production code, or vector expectations. The aggregate
`poll()` accounting is corrected to `4B + 128` KEM decapsulations, the
direct-derivation hash-work factor `MAX_SKIP + 1` is stated explicitly, and
the 22 sntrup761 / 11 McEliece figures are scoped to one drain (§7.3, §10);
the pending-memory estimate is replaced by a derived worst case — 72 KiB per
entry, 4.5 MiB per full store — made defensible by structural size pins at
admission and an implementation-test requirement (§5, §7.1, §16); the
diagnostic event log is bounded at `MAX_EVENTS = 256`, retaining the newest
records (§4.2, §10, §14); terminal-state semantics are completed with a
public, idempotent `abandon()` for D3 and post-terminal
`DesynchronizationError` from `receive_blob()`, `poll()`, and `send()` —
`poll()` checked before relay consumption — under a narrow
orchestrator-approved exception to the previous unchanged-`send()`
constraint (§11, §12); the mutation and snapshot rules are stated as an
explicit taxonomy instead of a blanket claim (§9.1); and the
manifest-registry inventory is an executable equation that excludes the
registry itself (§16, §17).

Implementation clarification (issue #21): the implementation PR records the
two mandatory clarifications of the implementation issue. First, the
pending-memory bound is made effective at the encoded-header level: unknown
message-header keys are rejected, the header carries exactly the mandatory
`v`, `kind`, `sid`, `n` keys plus only the optional `dh` and
counter-scheduled `ct_s` / `ct_m` keys, and each present `dh`, `ct_s`, and
`ct_m` value must be exactly twice its expected byte length in ASCII
hexadecimal characters, rejecting whitespace and every other character
`bytes.fromhex()` tolerates outside that representation (§5, §7.1, §16
item 7). Second, diagnostic events are implemented as fixed-template
strings with bounded counter or reason payloads: the existing templates are
preserved verbatim so the active `send()` path is not restructured, the
`MAX_EVENTS = 256` newest-first-retention ring covers all session event
producers, and the record-size figures count bounded logical event material
rather than interpreter-dependent Python object overhead (§4.2, §10, §14).

## 1. Scope and non-goals

This design defines the receive-side state machine and resource bounds that the
POC ratchet needs to support skipped message keys, out-of-order delivery, and
recovery after bounded loss, as required by issue #16. It covers the ordinary
message path only. The handshake, ready confirmation, prekey bundle, and relay
transport are untouched.

Out of scope, per the issue: fresh PQ prekeys, ready-confirmation replay
coverage, forged OPK Merkle-path coverage, persistent client storage, relay
hardening, groups, and multi-device. No wire field may be added, removed, or
reinterpreted: no chain identifiers, previous-counter fields, epoch identifiers,
or envelope version changes are introduced by this design.

Parameters in force (unchanged): `EPOCH = 3` (sntrup761 refresh every third
message of a direction), `M = 2` (McEliece refresh every second epoch),
`BLOCK = 4096`, `MAX_TEXT = 64 KiB`. `MAX_SKIP = 1000` per chain is adopted from
the canonical protocol draft; the POC does not deviate from it.

## 2. Chain-step model

The receiving chain for a direction evolves through per-message steps. To derive
the message key for counter `n`, the receiver must reproduce the chain state
after counters `1..n-1` of that direction, then apply the steps triggered by
message `n` itself:

| Step | Trigger | Inputs | Where the inputs live |
| --- | --- | --- | --- |
| Symmetric | every message | previous chain state | receiver state only |
| DH mix | sender's first send after it processed one of our messages | peer's new DH public key, our current DH secret | `dh` field of that one message header |
| PQ mix | `n % EPOCH == 0` (`ct_m` additionally at `n % (EPOCH*M) == 0`) | `ct_s` (and `ct_m`), shared secrets from decapsulation with our static KEM secret keys | `ct_s` / `ct_m` fields of that one message header |
| Message-key split | every message | chain state after the above | receiver state only |

Two facts drive the whole design:

1. The DH public key of an incoming DH step and the KEM ciphertexts of an
   incoming PQ step exist in exactly one envelope — the header of the message
   that carries them. They are never retransmitted.
2. The receiver can compute the PQ schedule of any counter (`n % EPOCH`,
   `n % (EPOCH*M)`), but the position of the *next* incoming DH step is not
   always computable from receiver state alone (§3.3).

The current implementation accepts only `n == recv_n + 1`, keeps replay digests
in an unbounded set, and stores nothing for skipped or future messages
(`lateo_poc/client.py`, `Session.receive_blob`). This design replaces the strict
ordering check with a bounded state machine while keeping the wire format
byte-identical and `send()` byte-identical on the active path; the only
approved `send()` change is a terminal-state entry guard (§11, §12).

## 3. Message classification

Every arriving message header is structurally validated first (§5). Messages are
then classified into exactly three classes; the design never blurs them.

### 3.1 Immediately derivable

The message key can be computed now and the message authenticated now:

- **In-order** (`n == recv_n + 1`): always attempted. Any DH or PQ inputs for
  `n` are in `n`'s own header.
- **Out-of-order with a provably pure gap** (`n > recv_n + 1`): every skipped
  counter in `(recv_n, n)` is a symmetric-only step, provable by the predicate
  in §3.3 and by the computable PQ schedule. Processing stages a skipped message
  key for every skipped counter, derives `n`'s key, and lets the AEAD adjudicate
  the whole attempt (§9). At POC parameters a pure gap is at most
  `EPOCH - 1 = 2` counters wide, because every third counter is a PQ step.

### 3.2 Pending

The message is structurally valid but its key cannot be derived yet because at
least one skipped counter in `(recv_n, n)` triggers a DH or PQ step whose header
inputs have not arrived. The envelope (header plus ciphertext) is stored in the
bounded pending store (§7) and retried, in counter order, whenever the receive
counter advances (§7.2). No key material is derived from a pending envelope.

Two situations produce pending messages:

- **PQ-blocked gap**: a counter with `n % EPOCH == 0` lies in the gap; its
  `ct_s` (and possibly `ct_m`) are missing.
- **DH-ambiguous gap**: the gap may contain an incoming DH step that the
  receiver cannot rule out (§3.3). Conservative classification keeps the
  message pending; this delays delivery but never loses it, because in-order
  arrivals and the drain path always attempt processing (§7.2).

### 3.3 The gap-purity predicate

A gap is *provably pure* (no DH step inside) when the receiver can prove that
no counter inside the gap can be a DH-carrying message of the peer. `G` counts
the incoming DH-carrying messages this session has processed, and `S` is this
session's send counter `send_n` (§4.2). Three premises, all true of the current
wire format and of the code under design:

- **Arming semantics.** The peer's `need_dh_send` is `True` at session start;
  every successful processing of one of our ratchet messages sets it `True`
  again; a DH-carrying send consumes it and sets it `False`
  (`lateo_poc/client.py`, `Session.send`, `Session.receive_blob`).
- **Single processing.** The peer processes each of our messages at most once
  (its digest and counter rules), so with `S` sends in total the peer has
  processed at most `S` distinct messages of ours, and its processing events
  are totally ordered in its own local time.
- **Chain invariant.** Our receive chain advances past a counter only by
  processing that counter (rows 1 and 3, drain) or across a gap that a
  row-6 commit certified DH-pure. By induction from session start, every
  DH-carrying message the peer has sent with a counter `<= recv_n` has been
  processed and is counted in `G`.

**Counting upper bound.** Let `D` be the number of DH-carrying messages the
peer has sent so far and `P` the number of messages of ours it has processed.
Between two consecutive DH-carrying sends the peer must re-arm, which requires
processing one of our messages in between; those inter-send processings are
distinct events bound to distinct messages, so `D <= P + 1 <= S + 1`. No
one-to-one mapping between our sends and the peer's DH responses is claimed,
and none exists: a batch of our messages processed between two peer sends arms
the flag once and produces at most one subsequent DH-carrying message, so `D`
can lie anywhere between `1` (monologue) and `S + 1` (tight alternation). The
bound is an upper bound on the peer's DH-carrying sends in terms of our
sends; it is not a correspondence.

**Purity.** Suppose, for contradiction, that a counter `c` in the gap
`(recv_n, n)` is DH-carrying. By the chain invariant the `G` processed
DH-carrying messages all have counters `<= recv_n < c`, so the peer has sent
at least `G + 1` DH-carrying messages; the counting bound then gives
`S >= D - 1 >= G`. Contrapositive:

> **Purity predicate.** When `G >= S + 1`, the gap is provably free of
> incoming DH steps. When `G <= S`, purity cannot be established from
> receiver state alone and the gap is treated as DH-ambiguous (§3.2).

Consequences, documented honestly:

- A receive-only party (`S = 0`) after processing the peer's first message
  (`G = 1`) satisfies the predicate: monologue gaps are derivable. This is
  exactly the scenario of the published out-of-order vector (`ratchet-v1.json`).
- Tight one-message-per-turn alternation keeps the predicate satisfied:
  `G = S + 1` is the boundary case the counting bound permits.
- Batched conversations (several sends per turn, as in the POC demo and the
  published vectors) generally do not satisfy it; their symmetric-only gaps are
  classified as pending and recovered through the drain path rather than through
  immediate skipped-key derivation. Delivery is delayed, not lost.
- The ready confirmation is not a ratchet send and does not count in `S`.

The predicate errs only toward delay: it never claims purity where the
counting bound leaves a DH step possible, and a mis-derivation is impossible to
commit because every derivation attempt is adjudicated by AEAD authentication
before any state changes (§9). Adversarial interleavings against the bound are
an explicit part of the implementation test plan (§16).

### 3.3.1 Demotion of the strict DH-presence check

The current check `has_dh == expect_dh_recv` is a correct prediction only under
strictly ordered delivery. When sends cross in flight (for example: we send
between two of the peer's in-flight messages), a legitimately mid-leg message can
arrive while `expect_dh_recv` is `True`, and a legitimately DH-carrying message
can arrive while it is `False`; the current code rejects the former and thereby
permanently wedges the receive chain, because the relay has already consumed the
envelope. The design therefore demotes `expect_dh_recv` to a non-validating
hint: incoming DH presence is accepted at any position, the chain step is
reproduced from the header, and the AEAD tag adjudicates authenticity. The
counter-deterministic PQ checks (`ct_s` present iff `n % EPOCH == 0`, `ct_m`
present iff `n % (EPOCH*M) == 0`) remain strict structural validations, because
they do not depend on delivery timing. No published vector pins the strict
DH-presence rejection, so no vector expectation changes as a result of this
demotion.

### 3.4 Unrecoverable with the current wire format

If a message carrying `dh`, `ct_s`, or `ct_m` is permanently lost, every later
message in that direction is permanently non-derivable: no symmetric iteration
can reconstruct a missing DH public key or a missing KEM ciphertext, and the
current wire format provides no chain or epoch identifier and no retransmission
hint. Such messages remain pending until the session terminates: through
desynchronization (§11), through application-level abandonment, or indefinitely
with bounded memory while the peer stays silent. The design does not pretend
otherwise, and no field is added to fix it in this workstream; the orchestrator
confirmed this outcome for the workstream (§15, §19 Q1–Q2).

## 4. Session state machine

### 4.1 States

| State | Meaning | Exit |
| --- | --- | --- |
| `AWAITING_READY` (initiator only) | pairwise queue not yet activated | ready confirmation processed → `ACTIVE`; §11 triggers on a forged pre-ready message, or `abandon()` (§11 D3), → `DESYNCHRONIZED` |
| `ACTIVE` | bounded state machine operating | `DESYNCHRONIZED` via §11 triggers, or the public `abandon()` operation (§11 D3) |
| `DESYNCHRONIZED` | terminal; ratchet secrets erased; counters, session id, reason and the bounded event log retained for observability | none; a new agreement (fresh handshake) is required |

### 4.2 State variables added to `Session` (all in-memory, POC has no persistence)

| Variable | Purpose | Bound |
| --- | --- | --- |
| `skipped_keys` | message keys for counters below the receive head, per chain generation | `MAX_SKIP` per generation, at most two generations live (§6) |
| `pending` | envelopes for counters above the receive head, keyed by counter | `MAX_PENDING` entries (§7) |
| `seen_digests` | bounded FIFO cache of processed blob digests | `MAX_REPLAY` entries (§8) |
| `generation` (`G`) | number of processed incoming DH-carrying messages / current chain generation index | unbounded counter (small integer) |
| `events` | bounded diagnostic event log: fixed-template records with one bounded counter or reason payload (§4.2) | `MAX_EVENTS = 256` records, newest retained (§10) |
| `desynchronized`, `desync_reason` | terminal flag and cause | — |

**Diagnostic event log.** `events` is a ring buffer of at most
`MAX_EVENTS = 256` records, retaining the newest ones: appending to a full
log evicts the oldest record (orchestrator decision, PR #19 review). Every
record is a fixed-template string with at most one bounded counter or
reason-code payload. The implementation clarification of issue #21 keeps the
existing templates — `"ready: ..."`, `"send n={n}: DH ratchet"`,
`"send n={n}: sntrup761 refresh"`, `"send n={n}: McEliece refresh"`,
`"recv n={n}: DH ratchet"`, `"recv n={n}: sntrup761 refresh"`,
`"recv n={n}: McEliece refresh"` — verbatim, so the active `send()` path is
not restructured and its event operations stay compatible; every new state
machine event uses the same fixed-template shape (skipped-key storage and
use, pending storage, drainage and drops, capacity deferral,
desynchronization), with the reason code drawn from a fixed vocabulary
(`excessive gap`, `abandoned`). The size figures count bounded logical event
material — the fixed template text plus its bounded payload, at most 64
bytes per record and at most 16 KiB per full log (§10) — and deliberately
exclude interpreter-dependent Python string-object overhead, which is
bounded instead by the fixed record count. Events are observability only:
no protocol decision reads them, and under event flooding an attacker can
churn the log and evict earlier records, so diagnostic retention is
best-effort while log size never is (§14).

`recv_n`, `recv_chain`, `need_dh_send`, `expect_dh_recv` (hint only),
`own_dh_sk`, `peer_dh_pk`, and the KEM secret-key references keep their current
meaning. The purity bound's `S` (§3.3) is not a new variable: it is the
existing send counter `Session.send_n`, which already counts every ratchet
message this session has sent. No `own_sends` field is added (orchestrator
decision, issue #18). The orchestrator review of PR #19 approves one narrow
exception to the previous unchanged-`send()` constraint: `send()` gains only
a terminal-state entry guard (§11). On a `DESYNCHRONIZED` session it raises
`DesynchronizationError` before any work; on an active session its derivation,
serialization, relay output, counters, events, and wire bytes are unchanged,
and every positive vector expectation stays byte-identical.

## 5. Receive pipeline

For each arriving envelope, in order:

1. **Digest check.** If the blob digest is in `seen_digests`, raise
   `ReplayError`. No state change.
2. **Structural validation.** Envelope decodes as protocol CBOR; `v == 1`;
   `kind == "msg"`; `sid` matches; `n` is an integer with `1 <= n <= 2^64 - 1`;
   `ct_s` / `ct_m` presence matches the PQ schedule for `n`. The header key
   set is exact: no unknown message-header key is accepted, and the header
   carries the mandatory `v`, `kind`, `sid`, and `n` keys plus only the
   optional `dh` and the counter-scheduled `ct_s` / `ct_m` keys (issue #21
   mandatory clarification). Field sizes are pinned at the encoded level, so
   that every later store bound is derivable from the representation
   actually admitted: each present `dh`, `ct_s`, and `ct_m` value contains
   exactly twice its expected byte length in ASCII hexadecimal characters —
   a present `dh` is 32 bytes (X25519, 64 characters), a present `ct_s` is
   1039 bytes (sntrup761, 2078 characters), a present `ct_m` is 194 bytes
   (Classic-McEliece-6960119, 388 characters) — and whitespace and every
   other character ignored or accepted by `bytes.fromhex()` outside that
   exact hexadecimal representation is rejected. The ciphertext is exactly
   `28 + k * BLOCK` bytes (12-byte nonce, `k` padding blocks, 16-byte tag)
   with `1 <= k <= 17` — `17 = ceil((4 + 244 + MAX_TEXT) / BLOCK)` is the
   largest honest padding multiple (§7.1), 244 bytes being the fixed body
   CBOR overhead. Oversized, misaligned, or misencoded inputs fail here
   like any other structural failure. The authenticated header bytes remain
   the AEAD associated data exactly as before; no honest sender's wire field
   is added, removed, or reinterpreted. All of these checks precede counter
   classification and pending admission. Failures raise `ProtocolError` or
   `ProfileError` with no state change. DH presence is not validated here
   (§3.3.1).
3. **Counter classification.** Apply the decision table below.
4. **Commit or rollback.** Only successful authentication commits state (§9);
   the mutation taxonomy of §9.1 classifies exactly which paths mutate what.
   After any successful commit, run the drain procedure (§7.2) and record the
   blob digest in `seen_digests`.

### 5.1 Per-message decision table

| # | Condition (`recv_n` = current receive counter, `gap = n - recv_n - 1`) | Class | Action | State change on success |
| --- | --- | --- | --- | --- |
| 1 | `n <= recv_n`, key present in the live skipped-key stores | old, stored | decrypt with the stored key and the header as AD; delete the key immediately after successful use | key removed; `need_dh_send` set (this is receipt of peer traffic, like every receive path); nothing else |
| 2 | `n <= recv_n`, no stored key | old, unknown | reject with `ProtocolError` (expired or already processed; a recent duplicate was already caught by the digest check in step 1) | none |
| 3 | `n == recv_n + 1` | in-order | derive from the current chain, applying DH and PQ steps from this header; AEAD adjudicates | commit chain, counters, generation rollover on DH, digest; then drain |
| 4 | `n > recv_n + 1`, `gap > MAX_SKIP` | excessive gap | enter `DESYNCHRONIZED` (canonical rule) | terminal transition (§11) |
| 5 | `n > recv_n + 1`, a PQ-schedule counter lies in the gap | PQ-blocked | store as pending (dedup by counter; capacity policy §7.1) | pending entry only |
| 6 | `n > recv_n + 1`, gap pure of PQ counters, `G >= S + 1`, and staging within the per-generation capacity (§6) | provably derivable | stage skipped keys for every gap counter, derive `n`, AEAD adjudicates | commit: staged keys stored, chain and `recv_n` advanced to `n`, generation rollover if this header carries `dh`, digest; then drain |
| 7 | `n > recv_n + 1`, gap pure of PQ counters but `G < S + 1` | DH-ambiguous | store as pending (same capacity policy) | pending entry only |
| 8 | `n > recv_n + 1`, gap pure of PQ counters, `G >= S + 1`, but staging would exceed the per-generation capacity (§6) | capacity-deferred | discard all staged state, store as pending under the §7.1 policy, record an explicit skipped-key-capacity event | pending entry and event only |

Row 4 is evaluated before rows 5–8, so an attacker-controlled counter never
drives more than `MAX_SKIP` chain iterations, and pending storage never
receives a message that the canonical rule has already declared
desynchronizing. Rows 5, 7, and 8 never derive anything; rows 3 and 6 derive
and let the AEAD tag decide. Row 8 never silently loses the candidate: the
envelope is retained in the pending store and reaches its drain turn once the
hole is filled (§6, §7.2). The state-change column describes successful
commits only; the full mutation rules, including the bounded mutations of
rows 5, 7, and 8 and the terminal transition of row 4, are §9.1.

## 6. Skipped-key store

- **Content.** One 32-byte message key per skipped counter, stored with its
  counter and chain generation.
- **Creation.** Only inside a staged derivation attempt (row 6), for counters
  that are symmetric-only steps of the current chain. Keys are never created
  from headers of messages that have not authenticated (§9); an attacker cannot
  plant keys.
- **Generations.** Each committed incoming DH step starts a new chain
  generation. The store keeps at most two live generations: the current one and
  the immediately previous one. When a new generation commits, the
  previous-previous store is dropped; messages two generations old can no longer
  be decrypted and are rejected as expired (row 2). This mirrors the canonical
  "per chain" bound: at most `MAX_SKIP` keys per chain, at most two chains
  retained, worst case `2 * MAX_SKIP` keys (§10).
- **Use and deletion.** A late message for a stored counter is decrypted with
  its key (row 1) and the key is deleted immediately after successful
  authentication — it is single-use. If the AEAD open fails, the key is kept (a
  forged filler must not destroy recovery material for the real message).
- **Capacity.** A staged attempt whose commit would exceed `MAX_SKIP` stored
  keys for the current generation is not committed: all staged material is
  discarded and no ratchet state mutates — the chain, counters, generation,
  skipped-key store, and digest cache are untouched (§9.1); the only mutations
  are the §7.1 pending admission and the skipped-key-capacity event. The
  candidate is not silently lost (orchestrator decision, issue #18; §19 Q3):
  row 8 stores it in the pending store under the §7.1 policy — including
  `PendingOverflowError` on a direct call if that store is itself full — and
  an explicit skipped-key-capacity session event records the deferral. The
  retained entry needs no staging when its turn comes: as in-order commits
  fill the hole (row 3), the deferred counter eventually becomes `recv_n + 1`
  and drains as an ordinary in-order entry (§7.2). Deferral is never a
  desynchronization trigger.

## 7. Pending store

### 7.1 Storage policy

- **Keying.** One entry per counter: the envelope's decoded `(header,
  ciphertext)` plus the blob digest computed at step 1 of §5. The header is
  kept exactly as structurally validated — its `v`, `kind`, `sid`, `n` and
  the optional `dh`, `ct_s`, `ct_m` hex strings are stored as decoded, never
  re-encoded — and the ciphertext is stored as raw bytes (nonce, AEAD
  ciphertext, tag). The retained 32-byte digest lets a drained entry commit
  exactly like a direct in-order arrival (§5 step 4, §7.2) without
  re-deriving the envelope's blob bytes; it stays well inside the per-entry
  bound below. Entries are unauthenticated by definition (they could not be
  derived when they arrived). An attacker who copies a session id can fill
  the store with forged entries; the bound below is the whole exposure.
- **Capacity.** `MAX_PENDING = 64` entries. The per-entry bound is derived,
  not guessed, from the structural admissibility of §5 and the profile: the
  ciphertext is at most `12 + 17 * BLOCK + 16 = 69,660` bytes (`k = 17`, the
  largest honest padding multiple, `ceil((4 + 244 + MAX_TEXT) / BLOCK)`),
  and the decoded header adds at most 2,562 hex characters of material
  (sid 16 B, `dh` 32 B, `ct_s` 1039 B, `ct_m` 194 B) plus fixed small
  fields. The strict encoded-header validation of §5 (issue #21 mandatory
  clarification) makes this figure describe the representation actually
  admitted: the header key set is exact and every hex field is exactly twice
  its pinned byte length in ASCII characters, so no padding, whitespace, or
  oversized encoding can enlarge an entry beyond the accounting. Each
  stored entry — header, ciphertext, and digest — is therefore below
  72 KiB, including interpreter object overhead, and a full store is below
  4.5 MiB at POC parameters. The earlier figures of roughly 10 KiB per
  padded envelope and less than 1 MiB per store were incorrect: they
  ignored `MAX_TEXT = 64 KiB` texts. The value 64 still covers realistic
  relay reordering bursts and remains small enough to exercise
  exhaustively in tests. The largest admissible pending entry and this
  accounting are pinned by an implementation test (§16 item 7).
- **Overflow.** When the store is full, a new pending candidate is dropped
  (first-come-first-served; older entries have smaller counters and better
  drain prospects). The drop is recorded as a session event with the counter;
  the candidate is not inserted and nothing else mutates (§9.1). `poll()`
  continues with the rest of the batch (§12), while a direct `receive_blob()`
  call raises `PendingOverflowError` so the explicit API never hides the loss
  — the event is recorded on both paths. Desynchronization is not forced by
  overflow.
- **Deduplication.** A second copy of a counter already pending is discarded:
  the retained entry is untouched, a duplicate-discard event records the
  counter, and nothing else mutates (§9.1). A duplicate completes nothing and
  aborting the batch over it would be destructive.
- **Nothing derived.** No KEM operation, no chain step, no key generation ever
  touches a pending envelope before its drain turn.

### 7.2 Drain procedure

After every successful commit (rows 1, 3, 6), the session drains in two passes:

**Pass 1 — in-order drain.** While the pending store contains an entry at
`recv_n + 1`, process that entry exactly like an in-order arrival (row 3):
reproduce its chain step from its own header, AEAD-open, and on success commit,
deliver the text, and continue. On AEAD or structural failure, drop the entry
(recorded as a drain-drop event) and stop the drain. The chain is never advanced
past a failed entry: advancing on an unauthenticated envelope — even a
symmetric one — would let a forged pending entry move the chain out of sync
with the sender, since the receiver cannot prove the counter was actually
sent. A drain failure is never a rollback of the already-committed direct
message (§9.1): the commit has authenticated, and the drain only removes or
advances store entries. The stop is not a wedge: the real counter, if the
sender ever sends or redelivers it, arrives through row 3, and later counters
can still bridge the hole through row 6, which stages a skipped key for the
failed counter; the dropped entry is then re-decrypted through the sweep
below if it is redelivered, or through row 1 if it arrives as a fresh
envelope.

**Pass 2 — sweep.** Every pending entry whose counter is now `<= recv_n` is
reconciled: if a live skipped key exists for its counter (created by a row-6
commit that jumped the chain past it), the entry is decrypted with that key
exactly as in row 1 and delivered; if no live key exists (for example after a
generation rollover dropped its store), the entry is dropped as expired
(recorded as a drain-drop event). AEAD failure in the sweep drops the entry
and keeps the key, as in row 1.

The drain always processes counters in increasing order and stops at the first
missing or failed counter, so each entry is attempted at most once per commit
and the per-commit cost is bounded by the number of drained entries plus at
most two KEM decapsulations per PQ-schedule entry (one sntrup761 at a counter
divisible by `EPOCH`, one McEliece additionally at a counter divisible by
`EPOCH*M`). No path in the drain ever advances the chain without a successful
AEAD open (§9).

### 7.3 Aggregate drain cost

The per-message budget in §10 does not by itself bound one commit or one
`poll()`. Worst cases at POC parameters (`EPOCH = 3`, `EPOCH*M = 6`):

- **Entries attempted by one commit.** Each drain attempts contiguous pending
  entries starting at `recv_n + 1` and stops at the first failure; every
  attempted entry leaves the store (delivered or dropped), and each entry is
  attempted at most once per commit. One commit therefore attempts at most
  `MAX_PENDING = 64` entries, whatever the traffic pattern.
- **KEM decapsulations for one commit's drain.** Pass-1 entries process like
  row 3: at most one sntrup761 decapsulation per entry at a counter divisible
  by `EPOCH`, plus at most one McEliece decapsulation at a counter divisible
  by `EPOCH*M`. Among any 64 consecutive counters at most 22 are divisible by
  3 and at most 11 by 6, so an entirely honest backlog of 64 consecutive real
  entries costs at most 22 sntrup761 plus 11 McEliece decapsulations for the
  whole drain. These figures cover the drain alone: the committing direct
  message may additionally decapsulate its own PQ inputs, at most one
  sntrup761 and one McEliece, so one full commit at POC parameters performs at
  most 23 sntrup761 and 12 McEliece decapsulations. An attacker gains no
  amplification: a forged entry is attempted once, pays at most one sntrup761
  plus one McEliece decapsulation before its AEAD failure stops the drain,
  and is then gone; sustaining that cost costs the attacker one re-posted
  forged envelope per drain trigger. Pass-2 sweep entries decrypt with
  stored keys and perform no KEM operation at all.
- **One `poll()` batch.** With `B` blobs in the fetched batch, the aggregate
  is at most `B` direct derivations plus at most `MAX_PENDING + B` drain
  attempts (the store holds at most 64 entries at any time, and every
  admitted entry is attempted at most once ever). Each direct derivation
  performs at most two KEM decapsulations for its own header inputs, and each
  drain attempt processes like row 3 and performs at most two more, so the
  conservative decapsulation bound is `2B + 2(B + 64) = 4B + 128` at
  `MAX_PENDING = 64`. The hash-work factor is explicit: a row-6 direct
  derivation stages at most `MAX_SKIP` skipped keys and derives its own step,
  at most `MAX_SKIP + 1` symmetric chain steps (two H256 invocations each;
  §10), so the batch costs at most `B * (MAX_SKIP + 1)` chain steps for the
  direct derivations plus at most one chain step per drain attempt
  (`B + 64`). At most `B + 64` texts are returned: each blob either delivers
  one direct text or admits one pending entry, never both, so direct texts
  plus drain deliveries stay within `B + 64`. Drains only remove store
  entries, so every structure stays within its §10 bound throughout; no
  aggregate path adds memory.

## 8. Replay handling

Three layers, in order:

1. `seen_digests`: a bounded FIFO cache of `MAX_REPLAY = 128` digests of
   processed envelopes (message and ready), giving the existing `ReplayError`
   taxonomy a cheap, recent window. It is advisory.
2. Counter check: `n <= recv_n` with no stored key is rejected (row 2) — this is
   the authoritative in-order replay rejection and holds for any age.
3. Skipped-key single use (§6): a replay of a previously out-of-order-accepted
   message fails after its key was deleted on first use.

Correctness does not depend on the digest cache: an evicted old replay is still
rejected by layer 2 or 3. `MAX_REPLAY = 128` bounds the cache to 4 KiB and covers
typical poll batches. The ready-confirmation path remains state-guarded
(`awaiting_ready`, one-shot `ready_key`), as today.

## 9. Atomicity: stage, authenticate, commit

Failed authentication or validation of the triggering message must leave the
session unchanged. The implementation must not commit intermediate state before
the AEAD tag verifies the message that drove the derivation:

- All keys, chain positions, generation indices, and digest records produced
  while servicing one message are computed into a staging area.
- Only after the message's own AEAD open succeeds are staging contents applied:
  staged skipped keys inserted, chain and counters advanced, generation rolled
  over if applicable, digest recorded, and the drain executed.
- On any failure of the triggering message's own derivation, staging is
  discarded and every observable field (chains, counters, flags, store sizes,
  digest-cache length) must be byte-identical to the pre-call snapshot. The
  existing `_snapshot` test pattern asserts this. The bounded `seen_digests`
  cache (§8) replaces the current unbounded `seen_blobs` set; entries are
  inserted only at commit time.

This deliberately improves on the reference Double Ratchet behavior, where
skipped keys are cached before the skipping message authenticates; here an
unauthenticated message can never leave keys or chain movement behind, which is
what makes the bounds in §10 attacker-proof.

### 9.1 Mutation and snapshot taxonomy

"No state change on failure" is not a blanket claim about every path: pending
admissions, deduplication, overflow drops, and the terminal transitions are
intentional, bounded mutations, and a drain failure after a successful direct
commit never rolls that commit back. Every path of §5–§7 and §11 falls into
exactly one class:

| Class | Paths | State effect |
| --- | --- | --- |
| (a) No mutation | digest replay (step 1); structural or profile failure (step 2); row 2; ready envelope passed to `receive_blob()`; direct AEAD failure (staging discarded); terminal-state guards on an already-`DESYNCHRONIZED` session | the session — chains, counters, flags, stores, digest cache, and event log — is byte-identical to the pre-call snapshot |
| (b) Intentional terminal transition | D1 (row 4); D3 `abandon()` (§11) | secrets erased, stores dropped, terminal fields and a desynchronization event set, observability fields retained (§13); D1 also raises `DesynchronizationError` — an error and a mutation together, by design |
| (c) Bounded admission mutations, no error | rows 5 and 7 (pending entry plus admission event); row 8 (pending entry, skipped-key-capacity event; staged derivation discarded); deduplication (duplicate-discard event, retained entry untouched) | only the pending entry and its event; every other field — including ratchet state and the digest cache — is byte-identical to the pre-call snapshot |
| (d) Bounded mutation plus error | pending store full at a direct admission | the overflow event is recorded, the candidate is not inserted, nothing else mutates, and `PendingOverflowError` is raised (§7.1) |
| (e) Drain failure after a successful direct commit | pass-1 AEAD or structural failure on a pending entry; sweep expiry; sweep AEAD failure (§7.2) | the direct commit persists exactly as committed — chain, counters, digest, delivered text — and the failing entry is dropped with its event; no rollback ever applies, and the failure never raises out of `receive_blob()` (§12) |

The snapshot-identity assertion applies to classes (a) and, except for the
pending entry and its event, to (c); classes (b), (d), and (e) have their own
exact assertions in the test plan (§16 item 8).

## 10. Resource bounds

`MAX_SKIP` alone does not bound every structure. Complete budget:

| Structure | Bound | Justification |
| --- | --- | --- |
| Skipped message keys | `MAX_SKIP = 1000` per chain generation, at most two live generations → `<= 2000` keys (~96 KiB) | canonical §8 value adopted unchanged; two generations match the canonical "per chain" retention (Signal-equivalent); accumulated-overflow reading confirmed by the orchestrator: explicit deferral, never a silent loss (§6, §19 Q3) |
| Pending envelopes | `MAX_PENDING = 64` entries (< 4.5 MiB) | per-entry bound derived from `MAX_TEXT`, `BLOCK`, encoding overhead, and the pinned header inputs — under 72 KiB per entry, covering the exact encoded representation admitted by the strict §5 validation (issue #21) plus the retained digest (§7.1); reordering bursts are shallow in a per-direction FIFO relay model; large enough for tests to exercise policy boundaries; overflow drops rather than desynchronizes (§7.1) |
| Replay digest cache | `MAX_REPLAY = 128` (4 KiB) | advisory fast path only (§8); correctness independent of the window |
| Diagnostic event log | `MAX_EVENTS = 256` records (16 KiB of bounded logical event material) | ring buffer retaining the newest records; fixed-template records with one bounded counter or reason payload; the 16 KiB figure counts the logical material, not interpreter-dependent Python object overhead (§4.2); observability only, never a protocol input |
| Per-message CPU | at most `MAX_SKIP + 1` symmetric chain steps — the staged gap plus the trigger's own step, two H256 each, sub-millisecond total — plus at most one sntrup761 and one McEliece decapsulation for the message's own PQ step | gap check (row 4) precedes derivation, capping the gap at `MAX_SKIP`; skipped counters are symmetric-only by construction; the decapsulation cost is inherited unchanged from the current in-order design (an attacker could already force it today) |
| Pending store stuffing | bounded by `MAX_PENDING` entries, each within the §7.1 per-entry bound | forged entries occupy bounded memory — the strict encoded-header validation of §5 rejects oversized ciphertexts, unknown header keys, and any non-exact hexadecimal encoding at admission — and are dropped at overflow; the relay can flood queues anyway, so this adds no new denial surface |
| One commit's drain | at most `MAX_PENDING` entries attempted; at most 22 + 1 sntrup761 and 11 + 1 McEliece decapsulations at POC parameters for one full commit | 22 sntrup761 / 11 McEliece bound the drain alone; the committing direct message may add its own PQ step (§7.3); every attempted entry leaves the store; a forged entry pays its KEM cost once and stops the drain (§7.3) |
| One `poll()` batch (`B` blobs) | at most `4B + 128` KEM decapsulations; at most `B * (MAX_SKIP + 1) + (B + 64)` symmetric chain steps (two H256 each); `B + 64` returned texts | two decapsulations per direct derivation and per drain attempt, `B + 64` drain attempts at most (§7.3); drains remove store entries only; no store grows mid-drain (§7.3) |
| Total session memory | O(1) with respect to traffic volume: stores above plus fixed chain/counter state | no structure grows with session lifetime |

Malicious large counters are rejected by row 4 (desynchronization) after O(1)
arithmetic, before any iteration. Repeated forged derivations cost at most
`MAX_SKIP + 1` chain steps each (two H256 invocations per step) and can never
commit state (§9). The aggregate per-commit and per-poll costs are budgeted in
§7.3.

## 11. Desynchronization

Triggers:

- **D1 — excessive gap (automatic, canonical).** A message whose gap exceeds
  `MAX_SKIP` (row 4). The canonical draft specifies this rule; the POC adopts
  it. The decision requires a structurally valid header but is intentionally
  made before authentication, because deriving `MAX_SKIP + 1` chain steps to
  authenticate the trigger would defeat the bound. Consequence, accepted and
  documented: an attacker who can post a structurally valid forged counter
  can force desynchronization of a live session; §14 records the capabilities
  required, the relay-equivalent denial-of-service comparison, and the
  beta-reconsideration marker (§19 Q5).
- **D2 — accumulated per-generation overflow.** Confirmed by the orchestrator
  (issue #18; §19 Q3): the candidate is explicitly deferred to the pending
  store with an event, staged state is discarded, nothing is silently lost,
  and this is not a desynchronization trigger (§6).
- **D3 — application abandonment.** The public, idempotent
  `Session.abandon()` operation is the explicit terminal transition for the
  application layer (for example after user action or an idle timeout on
  stuck pending entries). It performs no relay I/O — it neither fetches nor
  posts anything — and is callable in any non-terminal state: `ACTIVE`, or
  `AWAITING_READY` before the ready confirmation arrives, where the §13
  cleanup also clears `ready_key` if still set. It applies exactly the D1
  cleanup (§13), sets the terminal state with reason `abandoned`, records a
  desynchronization event, and returns normally. `abandon()` is idempotent:
  on an already-`DESYNCHRONIZED` session it is a no-op that neither repeats
  the cleanup nor raises.

Semantics: `DESYNCHRONIZED` is terminal. Further `receive_blob()` and
`poll()` calls raise `DesynchronizationError` immediately, and `poll()` performs
this check before it consumes anything from the relay: a terminal session
fetches no blobs, so a call that cannot deliver anything never destroys relay
state. `send()` raises `DesynchronizationError` through its terminal-state entry
guard (§4.2). The orchestrator review of PR #19 approves this guard as the
single narrow exception to the previous unchanged-`send()` constraint, and it
is the only `send()` change: on an active session its derivation,
serialization, relay output, counters, events, and wire bytes are unchanged,
and every positive vector expectation stays byte-identical (§16 item 1). All
ratchet secrets and stores are erased (§13); the session id, final counters,
reason, and the bounded event log (§4.2) are retained for observability.
Continued conversation requires a new agreement — a fresh handshake through
the prekey directory, per the canonical protocol.

D1 and D3 are intentional terminal transitions, not failed operations: the
snapshot rules of §9.1 treat them as their own class (b). The retained event
log is bounded by `MAX_EVENTS = 256` regardless of how many events the
terminal path or a preceding flood produced (§4.2).

Permanent loss resolves through these rules without a clock: if a DH/PQ-carrying
message is lost and the peer keeps sending, D1 eventually fires; if the peer
goes silent, the bounded stores simply persist until D3 or process exit. No
timeout heuristic is added to the protocol.

## 12. `receive_blob()` and `poll()` delivery semantics

The API stays text-only, but its cardinality changes with the state machine
(orchestrator decision, issue #18; §19 Q4):

- `receive_blob(blob) -> list[str]` returns the sequence of texts that one
  consumed envelope made decryptable, in delivery order:
  - **zero texts** — a pending admission: row 5 (PQ-blocked), row 7
    (DH-ambiguous), row 8 (capacity-deferred), or a duplicate of an
    already-pending counter discarded by deduplication (§7.1). Nothing was
    derived and nothing was delivered; a bounded event records the
    admission, deferral, or duplicate (§4.2).
  - **one text** — an ordinary delivery: row 3 (in-order), row 1 (late message
    with a stored skipped key), or a row 6 derivation whose drain delivered
    nothing further.
  - **several texts** — a committing row (1, 3, or 6) whose drain completed
    pending messages: the direct message's text first, then the drain's texts
    in counter order.
- `poll() -> list[str]` flattens these results across the fetched batch: ready
  confirmations are routed to the internal ready path and contribute no texts
  (a ready envelope passed to `receive_blob()` directly remains a structural
  `ProtocolError`, as today), and every message blob contributes exactly the
  sequence `receive_blob()` returns for it. A message accepted out of order
  through row 6 is delivered before the missing lower counters, so
  application-visible order may differ from counter order (as in the reference
  Double Ratchet); drain output is always in counter order.

Return and error cases of a direct `receive_blob()` call:

| Case | Result |
| --- | --- |
| rows 5, 7, 8; duplicate of a pending counter | `[]`; a bounded event records the admission, deferral, or duplicate; state otherwise unchanged beyond the pending entry (§9.1 class (c)) |
| rows 1, 3, 6 with an empty drain | `[text]` |
| rows 1, 3, 6 with drain deliveries | `[text, ...drain texts in counter order]` |
| digest already seen | `ReplayError`; no state change (§9.1 class (a)) |
| structural or profile failure; row 2; ready envelope | `ProtocolError` / `ProfileError`; no state change (§9.1 class (a)) |
| AEAD failure | `AuthenticationError`; staged state discarded (§9, §9.1 class (a)) |
| excessive gap (row 4) | `DesynchronizationError`; intentional terminal transition, not a no-state-change failure (§9.1 class (b), §11) |
| already-desynchronized session | `DesynchronizationError`; no state change (§9.1 class (a), §11) |
| pending store full at admission | `PendingOverflowError`; event recorded, candidate not inserted, nothing else mutates (§7.1, §9.1 class (d)) |

Drain cases never raise out of `receive_blob()`: a pending entry that fails
structurally or at its AEAD open is dropped with an event and stops pass 1; a
sweep entry with no live key is dropped as expired; AEAD failure in the sweep
drops the entry and keeps the key (§7.2). These are §9.1 class (e) paths: the
already-committed direct message is never rolled back. The texts of drained
entries are appended to the direct call's result.

Terminal-state API behavior (§11): after D1 or D3, `receive_blob()`, `poll()`,
and `send()` raise `DesynchronizationError` with no state change and no relay
I/O — `poll()` checks before it fetches anything, and `send()` through its
entry guard before any derivation. `abandon()` itself never raises and never
touches the relay; on a terminal session it is a silent no-op.

Batch semantics of `poll()` keep the existing fail-fast contract: structural,
authentication, replay, and desynchronization errors abort the batch and
propagate; blobs after the failure have already been consumed from the relay
and are lost; this is existing behavior, now documented. The single isolation
is pending-store overflow (§7.1): a capacity drop is recorded as an event and
the batch continues, because aborting would multiply a one-message loss into a
batch loss. A delivery-metadata API (counters, out-of-order flags) or an
application-level reorder buffer remains out of scope and would be a separate
change (§19 Q4).

## 13. Cleanup and zeroization

On entering `DESYNCHRONIZED` (D1/D3) the session must:

- clear `recv_chain`, `send_chain`, `own_dh_sk`, `ready_key` if still set, and
  the references used during the last derivation;
- clear both skipped-key generations and all staged material;
- drop the entire pending store;
- keep `sid`, `recv_n`, `send_n`, `generation`, the desync reason,
  and the bounded event log (`MAX_EVENTS = 256`, §4.2).

Client-owned bundle secrets (`own_sntrup_sk`, `own_mceliece_sk`) are shared
across sessions and belong to the `Client`; the session must drop its
references but must not zeroize the client's keys. Honest Python limitation:
`bytes` are immutable and CPython gives no guarantee about collected copies, so
the POC implements best-effort reference dropping only. Mandatory memory
zeroization (zeroizing allocators, `zeroize`-style semantics) is a requirement
recorded for the production-core ADR workstream, not achievable meaningfully in
this POC runtime.

## 14. Security and denial-of-service analysis

- **Wrong-key acceptance.** Impossible: every chain movement is bound to an
  AEAD tag before commit (§9). A forged DH or PQ header at most wastes bounded
  work and is dropped.
- **Key planting.** Impossible: skipped keys only enter the store together
  with a successfully authenticated message (§6, §9).
- **Memory.** Every attacker-influenced structure is capped (§10): the pending
  store (§7.1, under 4.5 MiB), the skipped-key store (§6), the replay digest cache
  (§8), and the diagnostic event log (§4.2, `MAX_EVENTS = 256`). Event-log
  *content* is attacker-churnable — forged blobs generate admission, drop, and
  desynchronization events that evict older records from the ring — so
  diagnostic retention under flooding is best-effort; event-log *size* never
  is.
- **CPU.** Row 4 caps derivation work per message at `MAX_SKIP + 1` symmetric
  chain steps (§10); the per-message KEM decapsulation cost existed before this
  change and is not amplifiable by the new paths (skipped counters are
  symmetric-only; a message's own PQ step is at most one sntrup plus one
  McEliece decapsulation).
- **Session-killing griefing.** Forged huge counters desynchronize a session
  (D1) without knowing any key. Required attacker capabilities: the victim's
  session id, which travels in the clear in every message header on the relay,
  and the ability to post one structurally valid blob into the victim's
  pairwise receive queue — trivial for a malicious relay operator (canonical
  threat model A3) and available to an active network adversary (A2) that
  controls a relay hop or obtains the queue's write credential. This
  pre-authentication trigger is a POC policy choice, not an inherent
  cryptographic consequence of the canonical rule: a production protocol could
  authenticate before deciding (deriving up to `MAX_SKIP` chain steps at
  bounded per-message cost) or adopt an authenticated desynchronization signal
  as canonical-protocol work. The POC chooses the pre-authentication trigger to
  preserve the O(1) rejection bound. It is a documented POC policy limitation,
  included in release notes, and marked for beta reconsideration (§19 Q5). It
  does not expand the documented denial surface: the same attacker can already
  deny service equally or more cheaply at the relay layer — drop a
  DH/PQ-carrying envelope, which is permanently unrecoverable with no
  retransmission contract, or flood the queues — so forged desynchronization is
  a relay-equivalent denial of service, not a new capability.
- **Replay.** Layered rejection (§8) preserves the published `ReplayError`
  taxonomy for recent duplicates and remains correct for arbitrarily old ones.
- **Forged pending entries.** Worst case: an attacker who copies a session id
  occupies bounded pending slots and, if an entry reaches the drain, causes one
  bounded derivation attempt that fails AEAD and is dropped. Because the drain
  never advances the chain past a failed entry (§7.2), a forged pending entry
  can neither move the chain, plant a key, nor wedge the session: the real
  counter still processes in order when it arrives, and the slot is freed on
  drop. First-come storage means a forged entry can displace a real envelope
  for the same counter; that loss is one message, strictly less than the
  whole-batch loss a forged blob already causes today through the fail-fast
  `poll()` abort.

## 15. Wire-format boundary and honest limits

No field is added, removed, or reinterpreted. Given the current header
(`v, kind, sid, n, dh?, ct_s?, ct_m?`):

1. Permanent loss of a `dh`/`ct_s`/`ct_m`-carrying message is unrecoverable
   (§3.4). The state machine turns this into bounded memory plus an eventual
   explicit terminal state; it cannot turn it into recovered plaintext.
2. DH-step positions inside a gap are fundamentally receiver-unknowable in some
   interleavings (no acknowledgments exist), which forces the conservative
   `G >= S + 1` predicate and makes batched conversations rely on pending
   storage more than on skipped keys.
3. A legitimate message dropped after a failed derivation attempt (possible
   only if the purity bound is wrong in an adversarial interleaving — the
   counting proof and the §16 interleaving tests argue it is not — or through
   the documented pending-overflow drop) is unrecoverable without sender
   redelivery, because the relay consumes on read and the wire carries no
   retransmission contract.

Each of these would be materially improved by a wire-format change (chain or
epoch identifier, previous-counter, or an explicit retransmission contract).
The orchestrator decision (issue #18; §19 Q1–Q2) is to retain the current wire
format in this workstream: permanent loss of DH/PQ inputs stays unrecoverable
here, and chain/epoch identifiers and retransmission contracts are deferred
canonical-protocol work for `lateo-im/lateo`. Nothing is implemented or
simulated in the POC.

## 16. Implementation test plan

New unit coverage (production semantics, deterministic hooks where randomness
must be pinned):

1. **Unchanged ordered delivery.** The existing end-to-end and vector consumers
   must keep passing with unchanged valid behavior and expectations; the
   consumers themselves are adapted in the same PR — to the list-returning
   `receive_blob()` API (§12) and the `ratchet-v2.json` migration (§17) — while
   in-order derivation paths and all published positive expectations
   round-trip byte-identically, send-path wire bytes included.
2. **One and multiple derivable gaps.** Monologue scenarios: deliver
   `n+2` while expecting `n+1` (single pure gap); deliver a boundary-carrying
   `n'` over a two-counter pure gap at `G >= S + 1`; assert skipped-key
   generation, delivery order, and store accounting.
3. **Before and after DH/PQ inputs become available.** Receiver with `S = 0`:
   post the leg's second/third envelopes before its DH-carrying first envelope;
   assert pending storage, no derivation, then full drain in order when the
   first envelope arrives. Same for an epoch-boundary envelope (`ct_s`)
   withheld behind a pure gap.
4. **Recovery of pending messages.** The §7.2 drain end to end, including a
   multi-message pending backlog draining in counter order, a failed pending
   entry stopping the drain without any chain movement, a row-6 commit that
   bridges a failed or missing counter and then delivers the stored entry
   through the sweep, and an entry expiring after a generation rollover.
5. **Permanent loss / desynchronization.** Forged structurally-valid header
   with `gap > MAX_SKIP` (no new recorded KEM material needed — the trigger is
   pre-authentication): assert the terminal state, the erased secrets, the
   retained observability fields, and that further receives raise
   `DesynchronizationError`. Also cover D3 and the post-terminal API (§11):
   `abandon()` transitions with no relay I/O and is idempotent (a second call
   on the terminal session is a silent no-op that does not repeat the
   cleanup); after D1 and after D3, `receive_blob()`, `poll()`, and `send()`
   raise `DesynchronizationError`, with `poll()` asserted to check before
   relay consumption (no fetch occurs) and `send()` asserted to raise before
   any derivation or counter movement while its active-session behavior,
   wire bytes included, stays byte-identical.
6. **Replay after out-of-order acceptance.** After a row-6 acceptance,
   redeliver the accepted envelope (digest replay) and, after the skipped
   counter's late arrival and key use, redeliver that one too; assert
   `ReplayError` and unchanged state snapshots.
7. **Bounds.** At POC parameters a pure gap is at most `EPOCH - 1 = 2` wide,
   so `MAX_SKIP` is exercised where it actually binds: the D1 boundary via
   forged structurally-valid envelopes (`gap = MAX_SKIP` still pends or
   derives; `gap = MAX_SKIP + 1` desynchronizes — the trigger is
   pre-authentication, so no recorded KEM material is needed); accumulated
   per-generation capacity via a seeded store (test-only state seeding, no
   invented primitives), asserting the explicit skipped-key-capacity event,
   the pending entry, the discarded staging, the otherwise-unchanged session
   state, and the eventual in-order recovery when the hole is filled;
   `MAX_PENDING` overflow drop-and-continue in `poll()` and raise in
   `receive_blob()`; the largest admissible pending entry — a `MAX_TEXT`
   message at `k = 17` padding blocks carrying `dh`, `ct_s`, and `ct_m`,
   admitted through row 5 or 7 — asserting the per-entry accounting
   (72 KiB) and the full-store accounting (4.5 MiB at 64 entries) of
   §7.1, plus the structural rejection of `k = 18`, misaligned ciphertext
   lengths, oversized header inputs, unknown message-header keys, and
   whitespace-padded or otherwise overlong hexadecimal strings that would
   decode to the expected number of bytes (§5, issue #21 mandatory
   clarification); `MAX_REPLAY` eviction falling
   back to counter-based rejection; `MAX_EVENTS` ring eviction retaining
   the newest 256 records under a synthetic event flood, with every
   retained record a bounded fixed-template string. If the
   implementation is ever rebased on canonical `EPOCH = 50`,
   a full-width staged derivation at `MAX_SKIP` becomes representable and must
   be added with deterministic hooks.
8. **State-unchanged assertions.** Snapshot comparisons organized by the §9.1
   taxonomy: byte-identical snapshots (event log included) around every
   class-(a) rejection and authentication failure, including a forged
   out-of-order header that fails AEAD after full staging; exact
   bounded-mutation assertions for class (c) admissions, row-8 deferrals, and
   deduplication (the pending entry and its event, everything else
   unchanged); class-(d) overflow (event recorded, candidate not inserted,
   nothing else mutated); class-(b) terminal transitions asserted by their
   own field lists (D1, D3); and class-(e) drain failures after a successful
   direct commit, asserting the committed prefix, the dropped entry, its
   event, and no rollback.
9. **Malicious counters and exhaustion.** `n = 2^64 - 1`, `n = 0`, non-integer
   `n`, repeated forged maximum-gap messages: O(1) rejection or the single D1
   transition, no store growth.
10. **Zeroization on exit.** After D1/D3, assert that chain and secret
    references are cleared and client-owned bundle keys remain usable by other
    sessions.
11. **Adversarial interleavings against the purity bound.** Constructed
    delivery sequences that exercise the counting upper bound of §3.3 instead
    of the withdrawn one-to-one claim: batched arming (several of our messages
    processed between two peer sends can still yield at most one DH-carrying
    message, so `S` may exceed the peer's DH count and gaps must stay
    pending); crossing sends (we send between two of the peer's in-flight
    messages and a gap message then arrives — pending, never a derivation);
    a withheld DH-carrying envelope followed by later in-flight counters
    (pending, then full in-order drain); and forged reorderings or duplicates
    designed to fake `G >= S + 1`, where every forged derivation must fail
    AEAD over a byte-identical state snapshot. These cases pin that the
    predicate errs only toward delay, never toward a wrong derivation.
12. **Aggregate drain cost.** With the deterministic hooks instrumented to
    count KEM decapsulations and chain steps, drive a worst-case drain (a full
    pending store of consecutive counters released by one commit) and a
    multi-commit `poll()` batch, and assert the §7.3 budget: entries
    attempted, decapsulations performed (at most `4B + 128` per `poll()`),
    symmetric chain steps staged (the `MAX_SKIP + 1` direct-derivation
    factor), texts returned, and no store exceeding its §10 bound mid-drain.

Timing-dependent cases (crossing sends, mid-leg DH steps) are covered by
constructed header sequences, since the harness controls relay order; item 11
makes the adversarial subset explicit, as the orchestrator review requires.

## 17. Test-vector migration plan

- **Archived-manifest registry.** `test-vectors/robust/` gains an explicit
  registry file, `manifest-registry.json`, listing every protocol manifest
  with its status (`active` or `archived`), the SHA-256 digest of the file's
  bytes, and, for archived manifests, the successor and reason. JSON is
  already the sanctioned administrative format for vector interchange; the
  registry contains no protocol object.

  The registry does not register itself: `manifest-registry.json` is
  administrative state, the only JSON file in the directory that is not a
  protocol manifest. The inventory is one executable equation, verified by a
  registry consumer in the implementation PR's tests. With `D` the set of JSON
  files in the directory, `P` the protocol manifests (`P` is `D` without
  `manifest-registry.json`), `R` the set of manifests the registry lists, and
  `A` and `C` the active and archived partition of `R`:

  - `R = P` — every JSON file in the directory other than the registry itself
    is registered, every registered manifest exists as a file, and the
    registry contains no entry for itself;
  - exactly one ratchet manifest is active: `ratchet-v2.json` after the
    migration, so `ratchet-v1.json` is in `C`;
  - every active manifest `m` retains at least one behavioral consumer in the
    suite executing its cases (the existing inventory rule, unchanged: a
    manifest without a registered consumer fails the suite);
  - every archived manifest `m` matches its recorded SHA-256 digest byte for
    byte, so any edit to a published expectation fails CI — archived manifests
    retain this registry/hash-integrity consumer and no active behavioral
    consumer;
  - `manifest-registry.json` itself is consumed by the registry consumer and
    by nothing else; it is not registered and its bytes are not digest-pinned
    (statuses legitimately change at archival).

  No silent inventory skip is possible from either side: an unregistered
  manifest file fails `R = P`, a registered-but-deleted file fails it too, and
  an edit to an archived manifest fails the digest check.
- **`ratchet-v1.json` stays byte-frozen in the repository.** Published
  expectations are never edited in place; `ratchet-out-of-order-rejected`
  documents the superseded receiving behavior and remains historically true for
  the revision that recorded it. At archival it is registered with the SHA-256
  digest of the file on `main` at `0c73a89`:
  `b02f0265d8fe071bf429a95c4017c5fcea975296ac3cf91dd06e9c6dce869e1e`.
- **A new `ratchet-v2.json` (manifest schema version unchanged) becomes the
  active ratchet manifest**, recorded with the implemented state machine,
  reusing the same fixed initial state, handshake cross-reference, and recorded
  material conventions. Every still-valid v1 case is re-pinned and no case
  silently disappears from the inventory. "Re-pinned, byte-identical" means
  the v2 consumer reproduces the same expected values: the send path and the
  in-order receive path must not change a single byte. The complete
  disposition of all 20 v1 cases:

  | v1 case | v2 disposition |
  | --- | --- |
  | `ratchet-initial-state` | re-pinned, byte-identical |
  | `ratchet-ready-sent` | re-pinned, byte-identical |
  | `ratchet-ready-processed` | re-pinned, byte-identical |
  | `ratchet-message-a1` | re-pinned, byte-identical |
  | `ratchet-message-a2` | re-pinned, byte-identical |
  | `ratchet-message-a3` | re-pinned, byte-identical |
  | `ratchet-message-a4` | re-pinned, byte-identical |
  | `ratchet-message-a5` | re-pinned, byte-identical |
  | `ratchet-message-a6` | re-pinned, byte-identical |
  | `ratchet-message-a7` | re-pinned, byte-identical |
  | `ratchet-message-b1` | re-pinned, byte-identical |
  | `ratchet-message-b2` | re-pinned, byte-identical |
  | `ratchet-message-b3` | re-pinned, byte-identical |
  | `ratchet-message-b4` | re-pinned, byte-identical |
  | `ratchet-message-b5` | re-pinned, byte-identical |
  | `ratchet-message-b6` | re-pinned, byte-identical |
  | `ratchet-message-b7` | re-pinned, byte-identical |
  | `ratchet-final-state` | re-pinned, byte-identical |
  | `ratchet-message-replay-rejected` | re-pinned unchanged; the replay taxonomy is unchanged |
  | `ratchet-out-of-order-rejected` | superseded and re-recorded: the third envelope arriving at `recv_n = 1` is accepted through row 6, pinning the skipped key for the missing counter, the accepted text, the advanced counter, and the late delivery of the missing envelope through the skipped-key path including single-use deletion |

- **New v2 vectors** beyond the re-pinned inventory: a two-counter pure gap
  ahead of a boundary-carrying envelope; pending storage behind a withheld
  DH-carrying envelope followed by full drain; pending storage behind a
  withheld epoch envelope (the pending vectors pin the zero-text pending
  admission and the pending-store state); replay after out-of-order
  acceptance; forged excessive-gap desynchronization; a state-unchanged
  authentication-failure case; and a capacity-deferral case pinning the
  skipped-key-capacity event and the later in-order recovery.
- The consumers (`test_ratchet_vectors.py`, `vector_support.py`) migrate to
  `ratchet-v2.json` in the implementation PR; `ERROR_TYPES` gains the new
  categories (for example `message-desynchronized`, `pending-store-overflow`).
  The migration modifies these consumers — adapting to the list-returning
  receive API and the v2 manifest — while the valid behavior and expectations
  they enforce stay unchanged (§16 item 1). Unknown-manifest-version and
  unknown-operation rules in the vector README apply unchanged.
- The vector README gains the registry section and a supersession note: v1
  remains published for historical interchange; its receive-behavior
  expectations describe the ordered-only POC and are superseded by v2 for the
  state machine.

## 18. Implementation issue checklist (no changes in this PR)

- `lateo_poc/client.py`: receive-side state machine per §4–§9 (stores,
  classification, staging, drain, desynchronization, bounded digest cache,
  `DesynchronizationError(ProtocolError)`, `PendingOverflowError`);
  `receive_blob()` returns a sequence of texts and `poll()` flattens the
  results (§12); the public, idempotent `abandon()` for D3 with the §13
  cleanup and no relay I/O (§11); the post-terminal guards —
  `receive_blob()` and `poll()` raise `DesynchronizationError` after D1/D3,
  `poll()` checking before relay consumption, and `send()` gaining only the
  terminal-state entry guard (§11, §12) — with all wire/serialization code
  untouched; the skipped-key-capacity deferral event (§6); `S` is
  `send_n`, with no `own_sends` variable (§4.2); the bounded event log with
  `MAX_EVENTS = 256` and the new session events for skipped-key
  generation/use, pending store/drain/drop, capacity deferral, and
  desynchronization (§4.2). In-repo callers (`demo.py`, tests) adapt to the new
  return cardinality in the same PR.
- Tests: new unit module for §16, including the adversarial-interleaving,
  terminal-state, and aggregate-cost items; consumer migration per §17,
  including the `manifest-registry.json` inventory equation.
- Vectors: `ratchet-v2.json` recording, `manifest-registry.json` with the
  archived v1 digest, and the README registry plus supersession notes.
- Documentation: implementation PR references this design; release-readiness
  record updated at the end of the workstream, including the
  beta-reconsideration marker for the pre-authentication D1 policy (§14).
- Constraints: production defaults equal the canonical `MAX_SKIP = 1000`; no
  test-only override of production bounds; deterministic hooks only where
  randomness must be pinned; no weakening of any surviving negative vector.

## 19. Orchestrator decisions on the architectural questions (issue #18)

The architectural questions Q1–Q5 were decided by the orchestrator in the
review recorded as issue #18. The decisions are part of this approved design;
none requires a wire-format change in this workstream.

- **Q1 — Recovery from permanently lost DH/PQ ratchet inputs.** Retain the
  current wire format. Permanent loss of a `dh`/`ct_s`/`ct_m` input is
  unrecoverable in this workstream; sender-side retention-and-redelivery
  contracts and ratchet-input retransmission are deferred canonical-protocol
  work in `lateo-im/lateo`. The design keeps the canonical outcome: bounded
  pending, eventual explicit desynchronization or abandonment, a new agreement
  for continued conversation (§3.4, §15).
- **Q2 — Chain/epoch identifier on the wire.** Deferred with Q1 to the
  canonical-protocol workstream. The conservative `G >= S + 1` pendinging of
  batched conversations and the residual drop risk of §15.3 stand until that
  work; the POC must not invent a field.
- **Q3 — `MAX_SKIP` interpretation.** Confirmed: `MAX_SKIP = 1000` per chain
  generation, at most two live generations; a single gap exceeding `MAX_SKIP`
  desynchronizes (canonical); accumulated per-generation overflow is an
  explicit, non-mutating deferral to the pending store that never silently
  loses the candidate and never desynchronizes (§6).
- **Q4 — `poll()` API.** The text-only API is approved with a changed
  cardinality: `receive_blob()` returns a sequence of texts — zero for a
  pending admission, one for an ordinary delivery, several when the drain
  completes pending messages — and `poll()` flattens these results (§12). A
  delivery-metadata or reorder-buffered API remains out of scope and would be
  a separate change.
- **Q5 — Desync-forcing by forged counters.** Accepted as a documented POC
  policy limitation, not as an inherent cryptographic consequence: the
  pre-authentication D1 trigger is a policy choice, the attacker capabilities
  and relay-equivalent denial of service are documented in §14, and the policy
  is marked for beta reconsideration in the release-readiness record and
  release notes.
