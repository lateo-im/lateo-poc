# Next Lateo POC release — draft release notes

**Status: draft. The release version and milestone are undecided. No release or
tag has been created.**

This release completes the ratchet state-machine hardening workstream for the
ROBUST proof of concept. Lateo remains experimental software, not
production-ready and not externally audited.

## Feature

- Messages can now arrive out of order and be recovered through bounded
  skipped-key storage, pending envelopes, and an authenticated two-pass drain.
- Resource use is bounded: up to 1,000 skipped keys per generation across two
  generations, 64 pending envelopes, 128 replay digests, and 256 diagnostic
  events with newest-record retention.
- Sessions now have explicit terminal desynchronization and idempotent
  abandonment behavior. Once terminal, sending, receiving, and polling stop;
  polling checks the terminal state before consuming relay messages.
- Message admission rejects unknown header fields, malformed or overlong
  hexadecimal values, unexpected PQ material, and oversized or misaligned
  ciphertexts before pending storage.
- The version 2 ratchet vectors cover ordered and out-of-order delivery,
  pending drains, replay, capacity deferral, authentication failure, and
  desynchronization. The previous vectors remain byte-frozen under an explicit
  manifest registry.

## Fix

- Ratchet derivation is staged and committed only after AEAD authentication, so
  forged messages cannot install skipped keys or advance the receive chain.
- Replay, skipped-key use, pending overflow, drain failures, and terminal
  transitions now have explicit state and error semantics.
- Diagnostic logging is bounded without changing the existing event text used
  by honest ordered sending.

## Breaking change

- **There is no wire-format break for honest ordered traffic.** Existing
  positive vector expectations and sender-produced wire bytes are unchanged.
- **The receive API has changed.** Receiving one envelope now returns a list of
  texts: empty for a pending admission, one for ordinary delivery, or several
  when pending messages drain. Polling flattens these lists. Integrators must
  update callers that expected one text or an exception for every out-of-order
  envelope.
- Valid out-of-order messages that the ordered-only POC rejected may now be
  accepted. Recovered texts are returned in decryptability order rather than
  being reordered into a global application sequence.

## Validation

The final code passed clean-checkout GitHub Actions validation with the
82-test suite and the end-to-end Alice/Bob demo:

https://github.com/lateo-im/lateo-poc/actions/runs/49261520968

Aggregate validation exercises a real multi-message polling batch and checks
the approved KEM, chain-step, returned-text, and pending-store bounds.

The documentation closeout must also merge and pass CI on the exact release
candidate before a version or tag is approved.

## Known limitations

- A forged excessive-gap envelope can desynchronize a session before
  authentication if the attacker can post to its receive queue. This is an
  accepted POC policy limitation, comparable to relay-level denial of service,
  and must be reconsidered before beta.
- Permanently losing an envelope that carries DH or PQ ratchet inputs remains
  unrecoverable. Recovery requires a new agreement; chain/epoch identifiers
  and retransmission contracts are deferred to canonical-protocol work.
- Conservative derivability can delay messages in bounded pending storage. A
  permanently unfilled gap can still require abandonment.
- Memory cleanup is best-effort in Python; stronger zeroization belongs to the
  future production-core design.
- Diagnostic events can be churned by flooding, although their storage remains
  bounded.
- Ratchet refreshes still target bundle KEM keys. Fresh PQ prekeys and rotation
  remain a separate protocol workstream.
- Lateo-generated vectors do not independently prove cryptographic correctness
  or interoperability with another implementation.
- The existing liboqs source-pin and compatibility-warning limitations remain;
  immutable sources and an officially compatible liboqs/liboqs-python pair are
  required before beta.

## Next workstreams

1. Fresh PQ prekeys and rotation, with separate protocol review.
2. Canonical-protocol work for ratchet-input recovery and identifiers.
3. A production-core ADR; Python remains the POC and test-oracle language.
