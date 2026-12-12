"""Consumers for the published end-to-end handshake protocol vectors.

The manifest scenario is replayed through the real Client and Session code
paths against the in-memory HTTP relay, driven only by the public test-only
material published in test-vectors/robust/handshake-v1.json. Every expected
value is read from the manifest, never hardcoded here.

The replay binds the fixed relay URL recorded in the manifest, because the
link (and therefore the transcript) contains that URL. If the port is
occupied the test fails rather than skipping.
"""
import base64
import copy
import hashlib
import os
import unittest
from urllib.parse import urlsplit

from deterministic import make_test_hooks
from vector_support import ERROR_TYPES, load_manifest

from lateo_poc import relay
from lateo_poc.client import (
    Client,
    decode_blob,
    encode_blob,
    fetch_bundle,
    rpc,
)
from lateo_poc.crypto_core import (
    H256,
    PROFILE_ROBUST,
    Curve,
    aead_open,
    combine_root,
    composite_verify,
    hkdf,
    unpad,
)
from lateo_poc.merkle import verify_path
from lateo_poc.serialization import protocol_dumps, protocol_loads


def _public_queue(queue):
    return {"qid": queue["qid"], "write": queue["write"]}


class HandshakeVectorTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.manifest = load_manifest("handshake")
        cls.scenario = cls.manifest["scenario"]
        cls.relay_url = cls.scenario["relay_url"]
        port = urlsplit(cls.relay_url).port
        cls.server = relay.start(port)
        try:
            cls._run_positive_scenario()
        except Exception:
            cls.server.shutdown()
            cls.server.server_close()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    # ------------------------------------------------------------------
    # manifest helpers

    @classmethod
    def _manifest_hooks(cls):
        """Build test hooks from the manifest material.

        The recorded KEM and SLH-DSA keypairs are deliberately shared by both
        peers and are the ones published in the responder bundle, so the public
        keys are injected from there and are not duplicated in the material.
        """
        material = copy.deepcopy(cls.manifest["material"])
        payload = cls.scenario["responder"]["static"]["payload"]
        material["kems"]["sntrup761"]["public_key_hex"] = payload["spk"]["sntrup"]
        material["kems"]["Classic-McEliece-6960119"]["public_key_hex"] = payload[
            "mceliece"
        ]
        material["slh_dsa"]["public_key_hex"] = payload["identity"]["slh"]
        return make_test_hooks(material)

    def _expected(self, vector_id):
        for vector in self.manifest["vectors"]:
            if vector["id"] == vector_id:
                return vector
        raise AssertionError(f"unknown vector {vector_id!r}")

    def _derive_from_manifest(self):
        """Recompute root and transcript from manifest inputs only."""
        vector = self._expected("handshake-initiator-derivation")
        inputs, expected = vector["input"], vector["expected"]
        responder = self.scenario["responder"]
        payload = responder["static"]["payload"]
        header = expected["init_header"]
        ik_sk = bytes.fromhex(inputs["initiator_private_keys_hex"]["ik_dh"])
        ek_sk = bytes.fromhex(inputs["initiator_private_keys_hex"]["ek_dh"])
        ek_pub = bytes.fromhex(header["eka"])
        bob_ik = bytes.fromhex(payload["identity"]["dh"])
        bob_spk = bytes.fromhex(payload["spk"]["dh"])
        opk_pub = bytes.fromhex(responder["opks"][0]["dh"])
        dh_parts = [
            Curve.dh(ik_sk, bob_spk),
            Curve.dh(ek_sk, bob_ik),
            Curve.dh(ek_sk, bob_spk),
            Curve.dh(ek_sk, opk_pub),
        ]
        self.assertEqual(
            [part.hex() for part in dh_parts], expected["dh_parts_hex"]
        )
        root, transcript = combine_root(
            link=responder["link"],
            bundle=responder["static"],
            ek_a_pub=ek_pub,
            ct_s=bytes.fromhex(expected["ct_s_hex"]),
            ct_m=bytes.fromhex(expected["ct_m_hex"]),
            dh_parts=dh_parts,
            ss_s=bytes.fromhex(expected["ss_s_hex"]),
            ss_m=bytes.fromhex(expected["ss_m_hex"]),
            alg_ids=payload["alg"],
        )
        self.assertEqual(transcript.hex(), expected["transcript_hex"])
        self.assertEqual(root.hex(), expected["root_hex"])
        return root, transcript

    # ------------------------------------------------------------------
    # scenario helpers

    @classmethod
    def _reset_relay(cls):
        with cls.server.state.lock:
            cls.server.state.bundles.clear()
            cls.server.state.queues.clear()

    @classmethod
    def _build_clients(cls, hooks):
        alice = Client(
            cls.scenario["initiator"]["name"],
            cls.relay_url,
            opk_count=cls.scenario["opk_count"],
            test_hooks=hooks,
        )
        bob = Client(
            cls.scenario["responder"]["name"],
            cls.relay_url,
            opk_count=cls.scenario["opk_count"],
            test_hooks=hooks,
        )
        return alice, bob

    @classmethod
    def _run_positive_scenario(cls):
        cls._reset_relay()
        cls.hooks = cls._manifest_hooks()
        cls.alice, cls.bob = cls._build_clients(cls.hooks)
        cls.session_a = cls.alice.initiate(
            cls.bob.link, cls.scenario["init_text"]
        )
        accepted = cls.bob.accept_next()
        assert len(accepted) == 1, accepted
        cls.session_b, cls.init_text = accepted[0]
        cls.ready_texts = cls.session_a.poll()

    def _fresh_scenario(self):
        """Rebuild both clients from the manifest material on a clean relay."""
        self._reset_relay()
        hooks = self._manifest_hooks()
        return (hooks, *self._build_clients(hooks))

    @staticmethod
    def _apply_mutation(target, path, value):
        """Apply a documented manifest mutation like 'payload.alg.kem_ntru'."""
        keys = path.split(".")
        node = target
        for key in keys[:-1]:
            node = node[key]
        node[keys[-1]] = value

    # ------------------------------------------------------------------
    # positive vectors

    def test_published_material(self):
        expected = self._expected("handshake-published-material")["expected"]
        initiator = self.scenario["initiator"]
        responder = self.scenario["responder"]
        payload = responder["static"]["payload"]

        self.assertEqual(self.bob.link, responder["link"])
        self.assertEqual(self.alice.link, initiator["link"])
        self.assertEqual(
            protocol_dumps(self.bob.static), protocol_dumps(responder["static"])
        )
        self.assertEqual(
            H256(protocol_dumps(self.bob.static)).hex(),
            expected["responder_fingerprint_hex"],
        )
        self.assertEqual(
            hashlib.sha256(protocol_dumps(self.bob.static)).hexdigest(),
            expected["responder_static_cbor_sha256"],
        )
        self.assertTrue(
            composite_verify(
                bytes.fromhex(payload["identity"]["ed"]),
                bytes.fromhex(payload["identity"]["slh"]),
                protocol_dumps(payload),
                responder["static"]["signature"],
            )
        )
        self.assertIs(expected["responder_signature_valid"], True)

        opk_root = bytes.fromhex(payload["opk_root"])
        for opk in responder["opks"]:
            item = {"id": opk["id"], "dh": opk["dh"]}
            self.assertTrue(
                verify_path(protocol_dumps(item), opk["path"], opk_root),
                opk["id"],
            )
        self.assertIs(expected["responder_opk_paths_valid"], True)
        self.assertEqual(
            [opk["id"] for opk in responder["opks"]], expected["opk_ids"]
        )
        with self.server.state.lock:
            remaining = self.server.state.bundles[self.bob.link["channel"]]["opks"]
        self.assertEqual(
            [opk["id"] for opk in remaining], expected["opk_ids"][1:]
        )

        self.assertEqual(
            H256(protocol_dumps(self.alice.static)).hex(),
            expected["initiator_fingerprint_hex"],
        )
        self.assertEqual(
            hashlib.sha256(protocol_dumps(self.alice.static)).hexdigest(),
            expected["initiator_static_cbor_sha256"],
        )
        self.assertEqual(self.alice.static["payload"]["identity"], initiator["identity_public"])
        self.assertEqual(
            self.alice.static["payload"]["opk_root"], initiator["opk_root_hex"]
        )
        self.assertEqual(
            _public_queue(self.alice.inbox), initiator["inbox_public"]
        )

    def test_initiator_derivation(self):
        vector = self._expected("handshake-initiator-derivation")
        inputs, expected = vector["input"], vector["expected"]
        self.assertEqual(inputs["text"], self.scenario["init_text"])
        self.assertEqual(
            bytes.fromhex(inputs["initiator_private_keys_hex"]["ik_dh"]),
            self.alice.ik_dh_sk,
        )
        self.assertEqual(
            bytes.fromhex(inputs["initiator_private_keys_hex"]["ek_dh"]),
            self.session_a.own_dh_sk,
        )

        root, transcript = self._derive_from_manifest()
        self.assertEqual(transcript, self.session_a.transcript)
        self.assertEqual(self.session_a.sid.hex(), expected["session_id_hex"])
        self.assertEqual(
            self.session_a.send_chain.hex(), expected["initiator_send_chain_hex"]
        )
        self.assertEqual(
            self.session_a.recv_chain.hex(), expected["initiator_recv_chain_hex"]
        )

        init_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/init-aead", length=32
        )
        self.assertEqual(init_key.hex(), expected["init_key_hex"])
        ready_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/ready-aead", length=32
        )
        self.assertEqual(ready_key.hex(), expected["ready_key_hex"])

        self.assertEqual(
            self.session_a.last_init_blob,
            base64.b64encode(
                bytes.fromhex(expected["init_envelope_cbor_hex"])
            ).decode("ascii"),
        )
        envelope = decode_blob(self.session_a.last_init_blob)
        self.assertEqual(envelope["h"], expected["init_header"])
        init_ct = bytes.fromhex(envelope["ct"])
        self.assertEqual(init_ct[:12].hex(), expected["init_nonce_hex"])
        self.assertEqual(expected["init_header"]["opk"], expected["consumed_opk_id"])
        body = protocol_loads(
            unpad(aead_open(init_key, protocol_dumps(expected["init_header"]), init_ct))
        )
        self.assertEqual(body, expected["init_body"])
        self.assertEqual(body["reply"], expected["reply_queue"])
        self.assertEqual(
            _public_queue(self.session_a.recv_queue), expected["reply_queue"]
        )

    def test_responder_processing(self):
        vector = self._expected("handshake-responder-processing")
        inputs, expected = vector["input"], vector["expected"]
        derive = self._expected("handshake-initiator-derivation")["expected"]

        self.assertEqual(self.init_text, expected["text"])
        self.assertEqual(self.session_b.transcript, self.session_a.transcript)
        self.assertEqual(self.session_b.sid.hex(), expected["session_id_hex"])
        self.assertEqual(self.session_b.sid.hex(), derive["session_id_hex"])

        # Identical chain state on initiator and responder.
        self.assertEqual(self.session_b.send_chain, self.session_a.recv_chain)
        self.assertEqual(self.session_b.recv_chain, self.session_a.send_chain)
        self.assertEqual(
            self.session_b.send_chain.hex(), expected["responder_send_chain_hex"]
        )
        self.assertEqual(
            self.session_b.recv_chain.hex(), expected["responder_recv_chain_hex"]
        )
        self.assertEqual(
            expected["responder_send_chain_hex"], derive["initiator_recv_chain_hex"]
        )
        self.assertEqual(
            expected["responder_recv_chain_hex"], derive["initiator_send_chain_hex"]
        )

        # The responder private keys published in the manifest reproduce the
        # same four DH shared secrets as the initiator keys.
        ik_a = bytes.fromhex(derive["init_header"]["ika"])
        ek_a = bytes.fromhex(derive["init_header"]["eka"])
        dh_parts = [
            Curve.dh(bytes.fromhex(inputs["responder_private_keys_hex"]["spk_dh"]), ik_a),
            Curve.dh(bytes.fromhex(inputs["responder_private_keys_hex"]["ik_dh"]), ek_a),
            Curve.dh(bytes.fromhex(inputs["responder_private_keys_hex"]["spk_dh"]), ek_a),
            Curve.dh(bytes.fromhex(inputs["responder_private_keys_hex"]["opk"]), ek_a),
        ]
        self.assertEqual([part.hex() for part in dh_parts], derive["dh_parts_hex"])
        root, transcript = self._derive_from_manifest()
        self.assertEqual(root.hex(), expected["root_hex"])
        self.assertEqual(transcript.hex(), expected["transcript_hex"])

        consumed = derive["consumed_opk_id"]
        self.assertNotIn(consumed, self.bob.opk_secrets)
        self.assertEqual(
            _public_queue(self.session_b.recv_queue), expected["session_inbox_public"]
        )
        self.assertEqual(
            _public_queue(self.session_b.send_queue),
            expected["responder_send_queue_public"],
        )

        ready_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/ready-aead", length=32
        )
        self.assertEqual(ready_key.hex(), expected["ready_key_hex"])
        self.assertEqual(
            self.session_b.last_ready_blob,
            base64.b64encode(
                bytes.fromhex(expected["ready_envelope_cbor_hex"])
            ).decode("ascii"),
        )
        envelope = decode_blob(self.session_b.last_ready_blob)
        self.assertEqual(envelope["h"], expected["ready_header"])
        ready_ct = bytes.fromhex(envelope["ct"])
        self.assertEqual(ready_ct[:12].hex(), expected["ready_nonce_hex"])
        body = protocol_loads(
            unpad(
                aead_open(ready_key, protocol_dumps(expected["ready_header"]), ready_ct)
            )
        )
        self.assertEqual(body, expected["ready_body"])
        self.assertEqual(body["queue"], expected["session_inbox_public"])

    def test_ready_processing(self):
        expected = self._expected("handshake-ready-processing")["expected"]
        derive = self._expected("handshake-initiator-derivation")["expected"]

        self.assertEqual(self.ready_texts, [])
        self.assertEqual(
            _public_queue(self.session_a.send_queue), expected["pairwise_queue"]
        )
        self.assertIs(self.session_a.awaiting_ready, False)
        self.assertIs(expected["initiator_awaiting_ready"], False)
        self.assertEqual(
            self.session_a.send_chain.hex(), expected["initiator_send_chain_hex"]
        )
        self.assertEqual(
            self.session_a.recv_chain.hex(), expected["initiator_recv_chain_hex"]
        )
        # The ready confirmation does not advance any chain.
        self.assertEqual(
            expected["initiator_send_chain_hex"], derive["initiator_send_chain_hex"]
        )
        self.assertEqual(
            expected["initiator_recv_chain_hex"], derive["initiator_recv_chain_hex"]
        )
        # The activated pairwise queue is the responder's session inbox,
        # advertised inside the encrypted ready body.
        responder_expected = self._expected("handshake-responder-processing")[
            "expected"
        ]
        self.assertEqual(
            expected["pairwise_queue"], responder_expected["session_inbox_public"]
        )
        self.assertNotEqual(
            expected["pairwise_queue"]["qid"],
            derive["reply_queue"]["qid"],
        )

    def test_recorded_kem_material_exactly_consumed(self):
        # Exactly the one recorded encapsulation per algorithm is used: the
        # handshake performs no hidden or extra KEM operation.
        self.hooks.kem.assert_exhausted()

    # ------------------------------------------------------------------
    # negative vectors

    def test_wrong_fingerprint_rejected(self):
        vector = self._expected("handshake-wrong-fingerprint-rejected")
        _, _, bob = self._fresh_scenario()
        with self.assertRaises(ERROR_TYPES[vector["expected"]["error"]]):
            fetch_bundle(vector["input"]["link"], consume_opk=False)
        # The rejection happens before any OPK is handed out.
        with self.server.state.lock:
            remaining = self.server.state.bundles[bob.link["channel"]]["opks"]
        self.assertEqual(len(remaining), self.scenario["opk_count"])

    def test_algorithm_downgrade_rejected(self):
        vector = self._expected("handshake-algorithm-downgrade-rejected")
        _, _, bob = self._fresh_scenario()
        mutated = copy.deepcopy(bob.static)
        for mutation in vector["input"]["mutations"]:
            self._apply_mutation(mutated, mutation["path"], mutation["value"])
        fingerprint = H256(protocol_dumps(mutated)).hex()
        self.assertEqual(fingerprint, vector["expected"]["fingerprint_hex"])
        channel = os.urandom(32).hex()
        link = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "relay": self.relay_url,
            "channel": channel,
            "fp": fingerprint,
        }
        rpc(self.relay_url, "PUT", "/b/" + channel, {"static": mutated, "opks": []})
        with self.assertRaises(ERROR_TYPES[vector["expected"]["error"]]):
            fetch_bundle(link, consume_opk=False)

    def test_init_ciphertext_tampering_rejected(self):
        vector = self._expected("handshake-init-tampering-rejected")
        derive = self._expected("handshake-initiator-derivation")["expected"]
        _, alice, bob = self._fresh_scenario()
        alice.initiate(bob.link, self.scenario["init_text"])
        # Drain the contact queue without accepting, so that the tampered
        # envelope is the only pending init message.
        rpc(self.relay_url, "GET", "/q/" + bob.inbox["qid"], token=bob.inbox["read"])
        tampered = encode_blob(
            {"h": derive["init_header"], "ct": vector["input"]["tampered_ct_hex"]}
        )
        rpc(
            self.relay_url,
            "POST",
            "/q/" + bob.inbox["qid"],
            {"blob": tampered},
            token=bob.inbox["write"],
        )
        with self.assertRaises(ERROR_TYPES[vector["expected"]["error"]]):
            bob.accept_next()
        # The failed authentication leaves the one-time prekey unconsumed.
        self.assertIn(derive["consumed_opk_id"], bob.opk_secrets)

    def test_opk_reuse_rejected(self):
        vector = self._expected("handshake-opk-reuse-rejected")
        derive = self._expected("handshake-initiator-derivation")["expected"]
        _, alice, bob = self._fresh_scenario()
        alice.initiate(bob.link, self.scenario["init_text"])
        accepted = bob.accept_next()
        self.assertEqual(len(accepted), 1)
        self.assertNotIn(derive["consumed_opk_id"], bob.opk_secrets)
        redelivered = base64.b64encode(
            bytes.fromhex(derive["init_envelope_cbor_hex"])
        ).decode("ascii")
        rpc(
            self.relay_url,
            "POST",
            "/q/" + bob.inbox["qid"],
            {"blob": redelivered},
            token=bob.inbox["write"],
        )
        with self.assertRaises(ERROR_TYPES[vector["expected"]["error"]]):
            bob.accept_next()
        # The rejected redelivery does not create a second session.
        self.assertEqual(len(bob.sessions), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
