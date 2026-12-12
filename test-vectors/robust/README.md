# ROBUST foundational test vectors

This directory contains versioned, language-neutral vectors for the deterministic building blocks of the Lateo ROBUST proof of concept. They cover deterministic CBOR, H256, HKDF, the ROBUST combiner, Merkle OPK commitments, padding, and AEAD.

JSON is used only for these interchange manifests. It is not a protocol serialization and must not be used for signatures, hashes, transcripts, associated data, or protocol envelopes. Objects identified as protocol structures must be encoded with the deterministic CBOR rules below before entering the cryptographic path.

## Provenance and intended use

Every vector has an `origin` object with one of these types:

- `upstream-standard`: the inputs and cryptographic outputs come from the cited standard. The `reference` and `url` fields identify the source.
- `lateo-generated`: the vector was produced by the referenced Lateo POC revision for regression and interoperability testing.

Lateo-generated vectors provide regression and interoperability coverage, not independent proof of cryptographic correctness. Agreement between two implementations and a Lateo-generated expected value does not replace validation against the underlying cryptographic specification.

Files containing fixed keys, input keying material, or shared secrets have a `secret_material` notice. All such material is public and test-only; it must never be used in a production system.

## Common manifest format

Each file has this envelope:

- `format`: `lateo-robust-foundational-vectors`;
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

## Python consumption

`tests/test_vectors.py` consumes every entry in all seven manifests. `tests/vector_support.py` resolves files relative to the repository rather than the process working directory. The manifest inventory test fails if a JSON vector file is present without a registered consumer, and each component test dispatches every operation or fails on an unknown one.
