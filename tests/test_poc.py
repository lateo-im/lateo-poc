import copy
import os
import unittest

from cryptography.exceptions import InvalidTag

from lateo_poc import relay
from lateo_poc.client import (
    Client,
    FingerprintError,
    ProfileError,
    ReplayError,
    decode_blob,
    fetch_bundle,
    rpc,
)
from lateo_poc.crypto_core import (
    ALG_IDS,
    H256,
    aead_open,
    aead_seal,
    combine_root,
    composite_verify,
    pad,
    unpad,
)
from lateo_poc.merkle import build_root, path_for, verify_path
from lateo_poc.serialization import protocol_dumps


class CombinerKAT(unittest.TestCase):
    def test_robust_fixed_vector(self):
        link = {
            "v": 1,
            "profile": 1,
            "relay": "http://relay.test",
            "channel": "11" * 32,
            "fp": "22" * 32,
        }
        bundle = {"payload": "KAT-ROBUST", "signature": "combiner-only"}
        root, transcript = combine_root(
            link=link,
            bundle=bundle,
            ek_a_pub=bytes(range(32)),
            ct_s=bytes((i * 7 + 1) % 256 for i in range(1039)),
            ct_m=bytes((i * 11 + 3) % 256 for i in range(194)),
            dh_parts=[bytes([x]) * 32 for x in (1, 2, 3, 4)],
            ss_s=bytes(range(32, 64)),
            ss_m=bytes(range(64, 96)),
        )
        self.assertEqual(
            transcript.hex(),
            "7bc897106b0f2b6b10ad2e0284d19fb816c48f7ffa0ea0a28fd3b293c09ad2d2",
        )
        self.assertEqual(
            root.hex(),
            "2cbc61d8fde2e385ac6326770ef6b51fe75541dd925e869aad6952e5b859ce233d"
            "d25d1d16ce979941bf0395755f7a992d353877d73a52de80d37eb6ed0299db",
        )


class PrimitiveTests(unittest.TestCase):
    def test_merkle_odd_tree_and_tamper(self):
        items = [f"opk-{i}".encode() for i in range(7)]
        root = build_root(items)
        for index, item in enumerate(items):
            path = path_for(items, index)
            self.assertTrue(verify_path(item, path, root))
            self.assertFalse(verify_path(item + b"x", path, root))
        with self.assertRaises(ValueError):
            build_root([])

    def test_padding_strict(self):
        for size in (0, 1, 100, 4091, 4092, 4096, 10000):
            raw = os.urandom(size)
            padded = pad(raw)
            self.assertEqual(len(padded) % 4096, 0)
            self.assertEqual(unpad(padded), raw)
        damaged = bytearray(pad(b"abc"))
        damaged[-1] = 1
        with self.assertRaises(ValueError):
            unpad(bytes(damaged))
        with self.assertRaises(ValueError):
            unpad(pad(b"abc")[:-1])

    def test_aead_tamper(self):
        key = b"k" * 32
        blob = bytearray(aead_seal(key, b"ad", b"lateo"))
        blob[-1] ^= 1
        with self.assertRaises(InvalidTag):
            aead_open(key, b"ad", bytes(blob))


class ProtocolIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = relay.start(0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.alice = Client("Alice-test", cls.base, opk_count=3)
        cls.bob = Client("Bob-test", cls.base, opk_count=3)
        cls.session_a = cls.alice.initiate(cls.bob.link, "init-test")
        accepted = cls.bob.accept_next()
        assert len(accepted) == 1
        cls.session_b, cls.first_text = accepted[0]
        assert cls.session_a.poll() == []  # attiva la coda pairwise di Bob

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_end_to_end_ratchet_and_replay(self):
        self.assertEqual(self.first_text, "init-test")
        self.assertEqual(self.session_a.sid, self.session_b.sid)
        init_header = decode_blob(self.session_a.last_init_blob)["h"]
        self.assertNotIn(init_header["opk"], self.bob.opk_secrets)
        self.assertNotEqual(self.session_b.recv_queue["qid"], self.bob.inbox["qid"])
        self.assertEqual(
            self.session_a.send_queue["qid"], self.session_b.recv_queue["qid"]
        )
        self.assertEqual(
            self.session_b.send_queue["qid"], self.session_a.recv_queue["qid"]
        )

        expected_a = [f"A{i}" for i in range(1, 7)]
        for text in expected_a:
            self.session_a.send(text)
        self.assertEqual(self.session_b.poll(), expected_a)
        expected_b = [f"B{i}" for i in range(1, 7)]
        for text in expected_b:
            self.session_b.send(text)
        self.assertEqual(self.session_a.poll(), expected_b)

        for session in (self.session_a, self.session_b):
            self.assertTrue(any("DH ratchet" in e for e in session.events))
            self.assertTrue(any("sntrup761 refresh" in e for e in session.events))
            self.assertTrue(any("McEliece refresh" in e for e in session.events))

        replay = self.session_a.send("replay-me")
        self.assertEqual(self.session_b.poll(), ["replay-me"])
        with self.assertRaises(ReplayError):
            self.session_b.receive_blob(replay)

    def test_wrong_fingerprint_aborts(self):
        bad = dict(self.bob.link)
        bad["fp"] = "00" * 32
        with self.assertRaises(FingerprintError):
            fetch_bundle(bad, consume_opk=False)

    def test_profile_and_algorithm_downgrade_abort(self):
        bad_profile = dict(self.bob.link)
        bad_profile["profile"] = 2
        with self.assertRaises(ProfileError):
            self.alice.initiate(bad_profile)
        with self.assertRaises(ProfileError):
            fetch_bundle(bad_profile, consume_opk=False)

        downgraded = copy.deepcopy(self.bob.static)
        downgraded["payload"]["alg"]["kem_ntru"] = "ML-KEM-768"
        channel = os.urandom(32).hex()
        link = dict(self.bob.link)
        link["channel"] = channel
        link["fp"] = H256(protocol_dumps(downgraded)).hex()
        rpc(
            self.base,
            "PUT",
            "/b/" + channel,
            {"static": downgraded, "opks": []},
        )
        with self.assertRaises(ProfileError):
            fetch_bundle(link, consume_opk=False)

    def test_composite_signature_cannot_be_stripped(self):
        payload = self.alice.static["payload"]
        signature = self.alice.static["signature"]
        args = (
            bytes.fromhex(payload["identity"]["ed"]),
            bytes.fromhex(payload["identity"]["slh"]),
            protocol_dumps(payload),
        )
        self.assertTrue(composite_verify(*args, signature))
        stripped = dict(signature)
        del stripped["slh"]
        self.assertFalse(composite_verify(*args, stripped))
        wrong_suite = dict(signature)
        wrong_suite["suite"] = "Ed25519"
        self.assertFalse(composite_verify(*args, wrong_suite))

    def test_private_keys_are_not_published(self):
        published = protocol_dumps(self.alice.static)
        for secret in (
            self.alice.ik_dh_sk,
            self.alice.spk_dh_sk,
            self.alice.ed_sk,
            self.alice.slh_sk,
            self.alice.sntrup_sk,
            self.alice.mceliece_sk,
        ):
            self.assertNotIn(secret.hex().encode(), published)

    def test_relay_removes_opk_after_download(self):
        channel = os.urandom(32).hex()
        rpc(
            self.base,
            "PUT",
            "/b/" + channel,
            {"static": {"test": True}, "opks": [{"id": 1}, {"id": 2}]},
        )
        first = rpc(self.base, "GET", "/b/" + channel)
        second = rpc(self.base, "GET", "/b/" + channel)
        third = rpc(self.base, "GET", "/b/" + channel)
        self.assertEqual(first["opk"], {"id": 1})
        self.assertEqual(second["opk"], {"id": 2})
        self.assertIsNone(third["opk"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
