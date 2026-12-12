import unittest

from lateo_poc.serialization import (
    protocol_dumps,
    protocol_loads,
    relay_json_dumps,
    relay_json_loads,
)


class DeterministicCborTests(unittest.TestCase):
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
