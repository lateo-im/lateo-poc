"""Backend-specific proof that libmceliece preserves the published KEM bytes."""

import json
import unittest
from pathlib import Path

from lateo_poc.crypto_core import ALG_IDS, Kem
from lateo_poc.mceliece import (
    CIPHERTEXT_BYTES,
    PUBLIC_KEY_BYTES,
    SECRET_KEY_BYTES,
    SHARED_SECRET_BYTES,
)

VECTOR_ROOT = Path(__file__).resolve().parents[1] / "test-vectors" / "robust"


class LibMcElieceBackendTests(unittest.TestCase):
    def test_fresh_roundtrip_and_exact_sizes(self):
        kem = Kem(ALG_IDS["kem_code"])
        public_key, secret_key = kem.generate()
        self.assertEqual(len(public_key), PUBLIC_KEY_BYTES)
        self.assertEqual(len(secret_key), SECRET_KEY_BYTES)
        ciphertext, shared_secret = kem.encap(public_key)
        self.assertEqual(len(ciphertext), CIPHERTEXT_BYTES)
        self.assertEqual(len(shared_secret), SHARED_SECRET_BYTES)
        self.assertEqual(
            Kem(ALG_IDS["kem_code"], secret_key).decap(ciphertext), shared_secret
        )

    def test_every_published_mceliece_decapsulation_is_preserved(self):
        checked = 0
        for manifest_name in ("handshake-v1.json", "ratchet-v2.json"):
            with (VECTOR_ROOT / manifest_name).open(encoding="utf-8") as stream:
                manifest = json.load(stream)
            record = manifest["material"]["kems"][ALG_IDS["kem_code"]]
            secret_key = bytes.fromhex(record["secret_key_hex"])
            kem = Kem(ALG_IDS["kem_code"], secret_key)
            for encapsulation in record["encapsulations"]:
                ciphertext = bytes.fromhex(encapsulation["ciphertext_hex"])
                expected = bytes.fromhex(encapsulation["shared_secret_hex"])
                self.assertEqual(kem.decap(ciphertext), expected, manifest_name)
                checked += 1
        self.assertEqual(checked, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
