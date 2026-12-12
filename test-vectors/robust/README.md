# ROBUST test vectors

This directory contains versioned, language-neutral vectors for the Lateo ROBUST proof of concept in two families:

- **foundational** manifests (`format: lateo-robust-foundational-vectors`) covering isolated deterministic building blocks: deterministic CBOR, H256, HKDF, the ROBUST combiner, Merkle OPK commitments, padding, and AEAD;
- **protocol** manifests (`format: lateo-robust-protocol-vectors`) covering composed end-to-end scenarios; the first one covers the complete ROBUST handshake and the second the ordered bidirectional ratchet from a fixed initial session state.

JSON is used only for these interchange manifests. It is not a protocol serialization and must not be used for signatures, hashes, transcripts, associated data, or protocol envelopes. Objects identified as protocol structures must be encoded with the deterministic CBOR rules below before entering the cryptographic path.

## Provenance and intended use

Every vector has an `origin` object with one of these types:

- `upstream-standard`: the inputs and cryptographic outputs come from the cited standard. The `reference` and `url` fields identify the source.
- `lateo-generated`: the vector was produced by the referenced Lateo POC revision for regression and interoperability testing.

Lateo-generated vectors provide regression and interoperability coverage, not independent proof of cryptographic correctness. Agreement between two implementations and a Lateo-generated expected value does not replace validation against the underlying cryptographic specification.

Files containing fixed keys, input keying material, or shared secrets have a `secret_material` notice. All such material is public and test-only; it must never be used in a production system.

## Common manifest format

Each file has this envelope:

- `format`: `lateo-robust-foundational-vectors` or `lateo-robust-protocol-vectors`;
- `version`: the integer manifest schema version, currently `1`;
- `component`: the component identifier;
- `notice`: the provenance limitation stated above;
- optional component-wide algorithm parameters;
- `vectors`: a non-empty array of vectors.

Every vector contains:

- `id`: a stable, globally unique lowercase identifier;
- `description`: a short English description;
- `origin`: provenance metadata as described above;
- `operation`: the operation a consumer must perform;
- `input`: explicit inputs for that operation;
- `expected`: expected outputs, a Boolean verification result, or expected error information.

Consumers must reject or report unknown manifest versions and unknown operations rather than silently skipping vectors. Adding a vector to an existing file must not require a new expected constant in the Python tests: each consumer iterates the complete `vectors` array.

### Binary values and protocol objects

Fields whose names end in `_hex` contain lowercase hexadecimal with two digits per byte. Arrays such as `items_hex` and `dh_parts_hex` apply the same rule to each element. The empty string represents an empty byte string. Merkle path `hash` fields use the same encoding, except for the intentionally malformed negative vector.

JSON cannot directly represent a CBOR byte string. Within a structured `value`, `link`, or `bundle` manifest field, an object of the form `{"$bytes": "00"}` denotes the byte string with the given hexadecimal contents. This wrapper is manifest syntax only and is removed before protocol encoding. Other JSON objects, arrays, strings, and integers map directly to the POC protocol data model.

For `equivalent_values`, JSON member order is used to construct maps with different insertion orders. It is not a JSON canonicalization rule. All represented maps must produce the same deterministic CBOR bytes.

### Negative results

`expected.error` is a symbolic error category. An implementation need not reproduce Python exception messages, but it must reject the input and report an equivalent error. The Python consumer maps the categories as follows:

| Category | Meaning | Python exception |
| --- | --- | --- |
| `invalid-cbor` | Malformed, non-preferred, non-deterministic, duplicate-key, or trailing-data CBOR input | `ValueError` |
| `empty-opk-batch` | Attempt to construct a Merkle tree with no leaves | `ValueError` |
| `invalid-authentication-path` | Malformed authentication-path data | `ValueError` |
| `invalid-padding` | Invalid block size, declared length, truncation, or non-zero padding | `ValueError` |
| `aead-authentication-failed` | Ciphertext or associated-data authentication failed | `cryptography.exceptions.InvalidTag` |

For Merkle verification failures that are reported as a Boolean rather than an exception, `expected` contains `valid: false` and `error: null`.

The handshake manifest adds protocol-level rejection categories:

| Category | Meaning | Python exception |
| --- | --- | --- |
| `fingerprint-mismatch` | The bundle fingerprint does not match the link fingerprint | `lateo_poc.client.FingerprintError` |
| `algorithm-downgrade` | The bundle algorithm registry differs from the ROBUST profile | `lateo_poc.client.ProfileError` |
| `init-authentication-failed` | The init envelope fails AEAD authentication | `lateo_poc.client.AuthenticationError` |
| `opk-already-consumed` | The init envelope reuses a one-time prekey that was already consumed | `lateo_poc.client.ProtocolError` |

The ratchet manifest adds two further rejection categories:

| Category | Meaning | Python exception |
| --- | --- | --- |
| `message-replay` | A message envelope that was already processed is redelivered | `lateo_poc.client.ReplayError` |
| `message-out-of-order` | A message arrives while the session expects a different message number, which the POC does not support | `lateo_poc.client.ProtocolError` |

## Deterministic CBOR: `deterministic-cbor-v1.json`

The encoding is RFC 8949 length-first core deterministic encoding: preferred serialization, definite lengths, and map keys sorted first by encoded key length and then bytewise lexical order. The POC restricts the data model to text-keyed maps, arrays, text strings, byte strings, and integers in the CBOR 64-bit range.

Operations:

- `encode_decode`: encode `input.value`, compare with `expected.cbor_hex`, decode it again, and encode every entry of `input.equivalent_values` to the same bytes.
- `decode`: pass `input.cbor_hex` to the strict protocol decoder and require `expected.error`.

The file includes an upstream RFC 8949 Appendix A example and Lateo-generated nested-map, insertion-order, and strict-decoder regression cases.

## H256: `h256-v1.json`

For `operation: hash`, compute:

```text
H256(data) = SHA-512(data)[0:32]
```

`input.data_hex` is the message and `expected.digest_hex` is the 32-byte result. These are Lateo-generated vectors for the POC's H256 construction, not vectors for the distinct standardized SHA-512/256 function.

## HKDF: `hkdf-v1.json`

For `operation: derive`, use HKDF as specified by RFC 5869 with SHA-512. Inputs are `ikm_hex`, `salt_hex`, `info_hex`, and the requested integer `length`. `expected.okm_hex` contains exactly `length` bytes. Empty salt and info fields are empty byte strings, not absent parameters.

## ROBUST combiner: `combiner-v1.json`

For `operation: combine`, `input.link`, `input.bundle`, and `input.alg_ids` are protocol objects to encode with deterministic CBOR. `expected.link_cbor_hex` and `expected.bundle_cbor_hex` pin the first two encodings.

The transcript is:

```text
H256(CBOR(link) || CBOR(bundle) || ek_a_pub || ct_s || ct_m)
```

The HKDF input keying material is:

```text
dh_parts[0] || ... || dh_parts[n-1] || ss_s || ss_m ||
"lateo/v1/init" || profile-byte || CBOR(alg_ids)
```

The quoted domain separator is ASCII and does not include a trailing zero. `profile-byte` is the unsigned profile integer encoded as one byte. Derive the root as:

```text
HKDF-SHA-512(ikm, salt=transcript, info="lateo/v1/root", length=64)
```

`expected.transcript_hex` and `expected.root_hex` contain the two outputs. Both three-DH and four-DH cases are present. Every DH and KEM shared secret is 32 bytes of public test-only material.

## Merkle OPK commitments: `merkle-v1.json`

Leaf and internal-node hashes are:

```text
leaf(item)  = H256("lateo/opk-leaf/" || item)
node(a, b)  = H256("lateo/opk-node/" || a || b)
```

The domain separators are ASCII. At each tree level, duplicate the last node if the level has an odd number of nodes, then hash adjacent pairs. Authentication-path steps contain a sibling `hash` and a `side`: `L` means `node(sibling, current)` and `R` means `node(current, sibling)`.

Operations:

- `build_and_verify`: build a tree from `input.items_hex`, compare `expected.root_hex`, compare every generated path with `expected.paths`, and verify every item against its indexed path and the root.
- `verify_path`: verify `input.item_hex` with `input.path` and `input.root_hex`; require either the Boolean result or the error in `expected`.
- `build_root`: build a tree from `input.items_hex` and require `expected.error`.

## Padding: `padding-v1.json`

A padded message is:

```text
uint32_be(len(data)) || data || zero-padding
```

The total length is a positive multiple of 4096 bytes. Zero padding is omitted when the length prefix and data already fill a complete block. The decoder must reject empty or non-block-multiple inputs, declared lengths exceeding the available contents, truncation, and any non-zero padding byte.

Operations:

- `pad_and_unpad`: pad `input.data_hex`, compare the complete result with `expected.padded_hex`, then unpad it and recover the original bytes.
- `unpad`: decode `input.padded_hex` and require `expected.error`.

Boundary cases include payloads of 4091, 4092, and 4093 bytes, covering one byte before, exactly at, and one byte after the first length-prefixed block boundary.

## AEAD: `aead-v1.json`

The algorithm is ChaCha20-Poly1305. The POC blob layout is:

```text
12-byte nonce || ciphertext || 16-byte authentication tag
```

Operations:

- `seal_and_open`: encrypt `input.plaintext_hex` with the explicitly supplied `input.key_hex`, `input.nonce_hex`, and `input.ad_hex`. Compare ciphertext, tag, and complete blob with `expected`, then decrypt and recover the plaintext.
- `open`: decrypt `input.blob_hex` with the supplied key and associated data and require `expected.error`.

The first vector is the upstream RFC 8439 Section 2.8.2 example. The remaining vectors are Lateo-generated interoperability and authentication-failure cases. Fixed nonces here are public test inputs and do not change the POC's runtime nonce generation.

## End-to-end handshake: `handshake-v1.json`

The first protocol-level manifest covers the complete ROBUST handshake as one ordered scenario: publication and verification of both peer bundles, the X3DH-style initiator derivation with both KEM encapsulations, responder processing of the init envelope, and initiator processing of the ready confirmation. Four negative vectors cover the required rejections. All keys, seeds, recorded signatures, encapsulations, and shared secrets are public test-only material identified by the `secret_material` notice; nothing in this file may be used in a production system.

### Scenario and material

The manifest adds two component-wide sections shared by every vector:

- `scenario` identifies the two peers and their published material. `relay_url` is fixed (`http://127.0.0.1:18787`) because the link, and therefore the transcript and every derived key, contains that URL; the Python consumer binds exactly this address. `scenario.responder.static` publishes the responder bundle in full because the transcript hashes its deterministic CBOR encoding; `scenario.responder.opks` lists the published OPK entries with their Merkle paths, and the relay hands them out in listed order. `scenario.initiator` pins the initiator bundle by fingerprint and SHA-256 of its CBOR encoding and publishes the small public fields (link, identity keys, OPK root, inbox).
- `material` holds the deterministic and recorded inputs: the four public seeds, the recorded KEM secret keys with exactly one encapsulation per algorithm, and the recorded SLH-DSA signatures keyed by the SHA-256 digest of each domain-separated message. The recorded KEM and SLH-DSA keypairs are the ones published in the responder bundle and are deliberately reused by both peers to keep the manifest bounded; this is a fixture simplification, not a protocol recommendation. Recorded public keys are therefore not duplicated in `material`: a consumer takes the KEM public keys from `payload.spk.sntrup` and `payload.mceliece`, and the SLH-DSA signature public key from `payload.identity.slh` in the responder bundle.

The test-only deterministic generation expands a seed into a byte stream as `SHA-256("lateo/test-only/randomness" || 0x00 || seed || counter)` chained from counter 0, discarding nothing. The curve and Ed25519 providers take the next 32 bytes of their stream as each private key and derive the public key. Entropy, OPK ids, queue identifiers, the bundle channel, and the two AEAD nonces are consumed from their streams in protocol order. An independent consumer can reconstruct the initiator bundle byte-for-byte from `material` with these rules; its fingerprint and digest must match the published pins.

`recorded_with` records the liboqs commit and liboqs-python binding used to produce the recorded PQ material, matching the pinned environment documented in the main README.

### Operations

The positive vectors must be consumed in order:

- `verify_published_material`: verify the responder link fingerprint (`H256(CBOR(static))`), the composite Ed25519+SLH-DSA signature over `CBOR(payload)`, and every OPK Merkle path against `payload.opk_root`; pin the initiator bundle by fingerprint and digest and check that the first published OPK is the one later consumed.
- `initiate`: run the initiator side. The inputs are the two published initiator private X25519 keys and the initial text. Expected values include the four DH shared secrets (both orderings of each pair agree), the recorded KEM ciphertexts and shared secrets, the transcript, the root key, the init AEAD key, the session id, the ready key, both initial chains, the reply queue, the nonce, the complete init header and body, and the full init envelope CBOR encoding.
- `accept_init`: run the responder side. The inputs are the three published responder private X25519 keys (identity, signed prekey, consumed OPK). Expected values include the recovered text, the identical transcript, root, session id, ready key, the mirrored chains, the responder session inbox, the ready envelope (nonce, header, body, full CBOR encoding), and the responder send queue after the ready confirmation. The consumed OPK secret is deleted from the responder state.
- `process_ready`: the initiator accepts the ready confirmation, activates the advertised pairwise queue, and no chain advances.

The negative vectors are self-contained fresh replays of the same scenario:

- `fetch_bundle` with `input.link` (a link with a mismatching fingerprint) must fail with `fingerprint-mismatch` before any OPK is handed out.
- `fetch_bundle` with `input.mutations` must apply each `{path, value}` mutation (dot-separated keys) to a copy of the responder static, recompute `H256(CBOR(mutated static))` — which must match `expected.fingerprint_hex` — and require `algorithm-downgrade` even though the link fingerprint matches the mutated bundle.
- `accept_init` with `input.tampered_ct_hex` replaces the ciphertext of the delivered init envelope with the published tampered value (the final byte flipped) and requires `init-authentication-failed`; the OPK stays unconsumed.
- `accept_init` with `input.redeliver: "init_envelope"` re-delivers the accepted init envelope bytes and requires `opk-already-consumed`.

## Bidirectional ratchet: `ratchet-v1.json`

The second protocol manifest covers the ordered ROBUST ratchet from a fixed initial session state: the state captured after one recording run of the real clients and handshake at the referenced revision. A consumer constructs the two sessions directly from the published state — root key, transcript, per-peer DH keys, the shared recorded KEM keypairs, and the two pairwise queues — and replays the ready confirmation plus seven messages per direction through the real session code paths. The fixed relay URL (`http://127.0.0.1:18788`, distinct from the handshake manifest's port) is bound by the Python consumer, which fails rather than skips if the port is occupied.

### Scenario and material

`scenario.initial_state` publishes, per peer, the construction inputs: the root key and transcript (shared), the private DH key with the peer DH public key, the pre-ready send queue (the responder's contact inbox, which carries no ratchet traffic), the receive queue, and the ready flag. `scenario.initial_state.peer_kem` publishes the sntrup761 public key in full and pins the Classic McEliece public key by SHA-256: it is the same recorded keypair published in `handshake-v1.json` and is deliberately not duplicated, so the roughly 1 MB key appears exactly once in the whole vector suite; a consumer must verify the digest and take the bytes from the handshake manifest's responder bundle.

`material` holds the deterministic seeds (curve for the DH ratchet keypairs, nonce for the ready envelope and every message), the recorded KEM secret keys, one SLH-DSA keypair (unused: the ratchet signs nothing), and the recorded encapsulations in scenario order: four sntrup761 (messages A3, A6, B3, B6) and two Classic McEliece (A6, B6). The entropy and Ed25519 seeds are required by the hook construction and are not consumed by this scenario. As in the handshake manifest, KEM public keys are injected by the consumer and not duplicated in `material`.

### Operations

The positive vectors must be consumed in order:

- `verify_initial_state`: both sessions constructed from the published state derive the same session id, ready key, and mirrored initial chains.
- `send_ready`: the responder's ready envelope, advertising the dedicated pairwise queue.
- `process_ready`: the initiator activates the pairwise queue and advances no chain.
- `send` (fourteen, in order): messages A1–A6, B1–B6, A7, B7 — seven per direction. The schedule observes the DH ratchet at A1, B1, A7 and B7 (the session start and every direction change), the sntrup761 refresh at messages 3 and 6 of each direction, and the Classic McEliece refresh at message 6. Every expected value is published: the complete header and body, the nonce, the message key, the chain before and after the transition, the DH secret and public ratchet key or the KEM ciphertexts and shared secrets when the step occurs, and the full envelope CBOR encoding. The receiver reproduces the same chain transition and plaintext.
- `verify_final_state`: mirrored chains and counters on both peers.

The negative vectors are self-contained fresh replays of the same scenario:

- `receive` with `input.redeliver` re-delivers a published message envelope that the receiver has already processed and requires `message-replay`; the session state is unchanged after the rejection.
- `receive` with `input.deliver` and `input.after_receiving` delivers the initiator's third envelope while the responder expects the second and requires `message-out-of-order`; the session state is unchanged after the rejection.

## Python consumption

`tests/test_vectors.py` consumes every entry in the seven foundational manifests and validates the metadata of all nine, including `handshake-v1.json` and `ratchet-v1.json`. `tests/test_handshake_vectors.py` consumes the handshake scenario: it replays the whole manifest through the real `Client` and `Session` code paths against the in-memory relay bound to `scenario.relay_url` (port 18787 on loopback; the test fails rather than skips if that port is occupied), asserts every expected value directly from the manifest, and exercises all four rejections in fresh replays. `tests/test_ratchet_vectors.py` consumes the ratchet scenario the same way from the fixed initial session state (port 18788), verifies the McEliece digest against `handshake-v1.json`, re-derives every chain transition from the published step inputs with the production KDF methods, and exercises both rejections in fresh replays with state-unchanged assertions plus a recorded-material exhaustion guard. `tests/vector_support.py` resolves files relative to the repository rather than the process working directory. The manifest inventory test fails if a JSON vector file is present without a registered consumer, and each component test dispatches every operation or fails on an unknown one.
