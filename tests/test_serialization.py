import unittest

from lateo_poc.serialization import (
    protocol_dumps,
    protocol_loads,
    relay_json_dumps,
    relay_json_loads,
)


class DeterministicCborTests(unittest.TestCase):
    def test_known_vector_and_insertion_order(self):
        self.assertEqual(
            protocol_dumps({"z": 1, "aa": 2}).hex(),
            "a2617a0162616102",
        )
        first = {
            "outer": {"z": [1, 2], "aa": {"second": b"\x00", "first": "à"}},
            "v": 1,
        }
        second = {
            "v": 1,
            "outer": {"aa": {"first": "à", "second": b"\x00"}, "z": [1, 2]},
        }
        encoded = protocol_dumps(first)
        self.assertEqual(encoded, protocol_dumps(second))
        self.assertEqual(protocol_loads(encoded), first)

    def test_preferred_serialization_and_definite_lengths(self):
        non_canonical = (
            "1800",          # zero codificato con un byte aggiuntivo
            "1a00000000",    # zero codificato con quattro byte aggiuntivi
            "bf616101ff",    # mappa a lunghezza indefinita
            "9f01ff",        # array a lunghezza indefinita
            "5f4100ff",      # byte string a lunghezza indefinita
        )
        for value in non_canonical:
            with self.subTest(value=value), self.assertRaises(ValueError):
                protocol_loads(bytes.fromhex(value))

    def test_rejects_unsorted_duplicate_and_trailing_data(self):
        non_canonical = (
            "a262616101617a02",  # chiavi non ordinate canonicamente
            "a2616101616102",    # chiave duplicata
            "a000",              # secondo oggetto dopo una mappa vuota
        )
        for value in non_canonical:
            with self.subTest(value=value), self.assertRaises(ValueError):
                protocol_loads(bytes.fromhex(value))

    def test_rejects_float_nan_and_infinity(self):
        values = (0.0, 1.5, float("nan"), float("inf"), float("-inf"))
        for value in values:
            with self.subTest(value=value), self.assertRaises(TypeError):
                protocol_dumps({"value": value})
        for encoded in ("f90000", "f97e00", "f97c00", "f9fc00"):
            with self.subTest(encoded=encoded), self.assertRaises(TypeError):
                protocol_loads(bytes.fromhex(encoded))

    def test_rejects_types_outside_protocol_model(self):
        cyclic = []
        cyclic.append(cyclic)
        values = (
            None,
            True,
            {1, 2},
            (1, 2),
            bytearray(b"raw"),
            {1: "chiave non testuale"},
            1 << 64,
            -(1 << 64) - 1,
            cyclic,
            object(),
        )
        for value in values:
            with self.subTest(value=repr(value)):
                with self.assertRaises((TypeError, ValueError)):
                    protocol_dumps(value)

    def test_binary_text_and_integer_roundtrip(self):
        value = {
            "raw": bytes(range(256)),
            "min": -(1 << 64),
            "max": (1 << 64) - 1,
            "text": "à",
            "items": [],
        }
        self.assertEqual(protocol_loads(protocol_dumps(value)), value)

    def test_relay_json_is_separate_from_protocol_cbor(self):
        value = {"write": "token", "read": "secret", "enabled": True}
        encoded = relay_json_dumps(value)
        self.assertEqual(
            encoded,
            b'{"enabled":true,"read":"secret","write":"token"}',
        )
        self.assertEqual(relay_json_loads(encoded), value)
        protocol_value = {"write": "token", "read": "secret"}
        self.assertNotEqual(protocol_dumps(protocol_value), encoded)


if __name__ == "__main__":
    unittest.main(verbosity=2)
