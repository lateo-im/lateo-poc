"""Consumers for every published language-neutral foundational vector."""
import unittest

from lateo_poc.crypto_core import (
    H256,
    aead_open,
    aead_seal,
    combine_root,
    hkdf,
    pad,
    unpad,
)
from lateo_poc.merkle import build_root, path_for, verify_path
from lateo_poc.serialization import protocol_dumps, protocol_loads
from vector_support import (
    ERROR_TYPES,
    MANIFEST_FORMATS,
    VECTOR_FILES,
    load_manifest,
    protocol_value,
)


class ManifestTests(unittest.TestCase):
    def test_inventory_metadata_and_identifiers(self):
        # File-set integrity is owned by the manifest-registry consumer
        # (tests/test_manifest_registry.py, design §17: R = P, exactly one
        # active manifest per registered consumer, archived digests frozen).
        # This test validates the metadata of every active manifest.
        identifiers = set()
        for component in VECTOR_FILES:
            with self.subTest(component=component):
                manifest = load_manifest(component)
                self.assertEqual(manifest["format"], MANIFEST_FORMATS[component])
                self.assertEqual(manifest["version"], 1)
                self.assertEqual(manifest["component"], component)
                self.assertIn("not independent proof", manifest["notice"])
                self.assertTrue(manifest["vectors"])
                if component in {"hkdf", "combiner", "aead", "handshake", "ratchet"}:
                    self.assertIn("public test-only", manifest["secret_material"])
                for vector in manifest["vectors"]:
                    identifier = vector["id"]
                    self.assertRegex(identifier, r"^[a-z0-9][a-z0-9-]*$")
                    self.assertNotIn(identifier, identifiers)
                    identifiers.add(identifier)
                    self.assertTrue(vector["description"])
                    origin = vector["origin"]
                    self.assertIn(origin["type"], {"upstream-standard", "lateo-generated"})
                    self.assertTrue(origin["reference"])
                    if origin["type"] == "upstream-standard":
                        self.assertTrue(origin["url"].startswith("https://"))
                    else:
                        self.assertEqual(origin["purpose"], "regression and interoperability")
                    self._assert_lowercase_hex_fields(vector)

    def _assert_lowercase_hex_fields(self, value, key=None):
        if isinstance(value, dict):
            for child_key, child in value.items():
                if child_key == "$bytes":
                    self._assert_hex(child)
                else:
                    self._assert_lowercase_hex_fields(child, child_key)
        elif isinstance(value, list):
            for child in value:
                self._assert_lowercase_hex_fields(child, key)
        elif key is not None and key.endswith("_hex"):
            self._assert_hex(value)

    def _assert_hex(self, value):
        self.assertIsInstance(value, str)
        self.assertEqual(len(value) % 2, 0)
        self.assertRegex(value, r"^[0-9a-f]*$")


class DeterministicCborVectorTests(unittest.TestCase):
    def test_all_vectors(self):
        for vector in load_manifest("deterministic-cbor")["vectors"]:
            with self.subTest(vector=vector["id"]):
                inputs = vector["input"]
                expected = vector["expected"]
                if vector["operation"] == "encode_decode":
                    value = protocol_value(inputs["value"])
                    encoded = protocol_dumps(value)
                    self.assertEqual(encoded.hex(), expected["cbor_hex"])
                    self.assertEqual(protocol_loads(encoded), value)
                    for alternative in inputs.get("equivalent_values", []):
                        self.assertEqual(
                            protocol_dumps(protocol_value(alternative)), encoded
                        )
                elif vector["operation"] == "decode":
                    with self.assertRaises(ERROR_TYPES[expected["error"]]):
                        protocol_loads(bytes.fromhex(inputs["cbor_hex"]))
                else:
                    self.fail(f"Unknown operation: {vector['operation']}")


class HashAndKdfVectorTests(unittest.TestCase):
    def test_all_h256_vectors(self):
        for vector in load_manifest("h256")["vectors"]:
            with self.subTest(vector=vector["id"]):
                if vector["operation"] != "hash":
                    self.fail(f"Unknown operation: {vector['operation']}")
                self.assertEqual(
                    H256(bytes.fromhex(vector["input"]["data_hex"])).hex(),
                    vector["expected"]["digest_hex"],
                )

    def test_all_hkdf_vectors(self):
        for vector in load_manifest("hkdf")["vectors"]:
            with self.subTest(vector=vector["id"]):
                if vector["operation"] != "derive":
                    self.fail(f"Unknown operation: {vector['operation']}")
                inputs = vector["input"]
                self.assertEqual(
                    hkdf(
                        bytes.fromhex(inputs["ikm_hex"]),
                        salt=bytes.fromhex(inputs["salt_hex"]),
                        info=bytes.fromhex(inputs["info_hex"]),
                        length=inputs["length"],
                    ).hex(),
                    vector["expected"]["okm_hex"],
                )


class CombinerVectorTests(unittest.TestCase):
    def test_all_vectors(self):
        for vector in load_manifest("combiner")["vectors"]:
            with self.subTest(vector=vector["id"]):
                if vector["operation"] != "combine":
                    self.fail(f"Unknown operation: {vector['operation']}")
                inputs = vector["input"]
                expected = vector["expected"]
                link = protocol_value(inputs["link"])
                bundle = protocol_value(inputs["bundle"])
                self.assertEqual(protocol_dumps(link).hex(), expected["link_cbor_hex"])
                self.assertEqual(
                    protocol_dumps(bundle).hex(), expected["bundle_cbor_hex"]
                )
                root, transcript = combine_root(
                    link=link,
                    bundle=bundle,
                    ek_a_pub=bytes.fromhex(inputs["ek_a_pub_hex"]),
                    ct_s=bytes.fromhex(inputs["ct_s_hex"]),
                    ct_m=bytes.fromhex(inputs["ct_m_hex"]),
                    dh_parts=[bytes.fromhex(item) for item in inputs["dh_parts_hex"]],
                    ss_s=bytes.fromhex(inputs["ss_s_hex"]),
                    ss_m=bytes.fromhex(inputs["ss_m_hex"]),
                    profile=inputs["profile"],
                    alg_ids=inputs["alg_ids"],
                )
                self.assertEqual(transcript.hex(), expected["transcript_hex"])
                self.assertEqual(root.hex(), expected["root_hex"])


class MerkleVectorTests(unittest.TestCase):
    def test_all_vectors(self):
        for vector in load_manifest("merkle")["vectors"]:
            with self.subTest(vector=vector["id"]):
                inputs = vector["input"]
                expected = vector["expected"]
                operation = vector["operation"]
                if operation == "build_and_verify":
                    items = [bytes.fromhex(item) for item in inputs["items_hex"]]
                    root = build_root(items)
                    self.assertEqual(root.hex(), expected["root_hex"])
                    for expected_path in expected["paths"]:
                        index = expected_path["index"]
                        path = path_for(items, index)
                        self.assertEqual(path, expected_path["steps"])
                        self.assertTrue(verify_path(items[index], path, root))
                elif operation == "verify_path":
                    arguments = (
                        bytes.fromhex(inputs["item_hex"]),
                        inputs["path"],
                        bytes.fromhex(inputs["root_hex"]),
                    )
                    if expected.get("error"):
                        with self.assertRaises(ERROR_TYPES[expected["error"]]):
                            verify_path(*arguments)
                    else:
                        self.assertEqual(verify_path(*arguments), expected["valid"])
                elif operation == "build_root":
                    with self.assertRaises(ERROR_TYPES[expected["error"]]):
                        build_root(
                            [bytes.fromhex(item) for item in inputs["items_hex"]]
                        )
                else:
                    self.fail(f"Unknown operation: {operation}")


class PaddingVectorTests(unittest.TestCase):
    def test_all_vectors(self):
        for vector in load_manifest("padding")["vectors"]:
            with self.subTest(vector=vector["id"]):
                inputs = vector["input"]
                expected = vector["expected"]
                if vector["operation"] == "pad_and_unpad":
                    data = bytes.fromhex(inputs["data_hex"])
                    padded = bytes.fromhex(expected["padded_hex"])
                    self.assertEqual(pad(data), padded)
                    self.assertEqual(unpad(padded), data)
                elif vector["operation"] == "unpad":
                    with self.assertRaises(ERROR_TYPES[expected["error"]]):
                        unpad(bytes.fromhex(inputs["padded_hex"]))
                else:
                    self.fail(f"Unknown operation: {vector['operation']}")


class AeadVectorTests(unittest.TestCase):
    def test_all_vectors(self):
        for vector in load_manifest("aead")["vectors"]:
            with self.subTest(vector=vector["id"]):
                inputs = vector["input"]
                expected = vector["expected"]
                key = bytes.fromhex(inputs["key_hex"])
                ad = bytes.fromhex(inputs["ad_hex"])
                if vector["operation"] == "seal_and_open":
                    nonce = bytes.fromhex(inputs["nonce_hex"])
                    plaintext = bytes.fromhex(inputs["plaintext_hex"])
                    blob = aead_seal(key, ad, plaintext, nonce=nonce)
                    self.assertEqual(blob.hex(), expected["blob_hex"])
                    self.assertEqual(blob[:12], nonce)
                    self.assertEqual(blob[12:-16].hex(), expected["ciphertext_hex"])
                    self.assertEqual(blob[-16:].hex(), expected["tag_hex"])
                    self.assertEqual(aead_open(key, ad, blob), plaintext)
                elif vector["operation"] == "open":
                    with self.assertRaises(ERROR_TYPES[expected["error"]]):
                        aead_open(key, ad, bytes.fromhex(inputs["blob_hex"]))
                else:
                    self.fail(f"Unknown operation: {vector['operation']}")

    def test_explicit_nonce_must_be_12_bytes(self):
        with self.assertRaises(ValueError):
            aead_seal(b"\x00" * 32, b"", b"", nonce=b"\x00" * 11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
