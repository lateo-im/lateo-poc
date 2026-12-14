"""Consumers for the published bidirectional ratchet protocol vectors.

The manifest scenario starts from the fixed initial session state published
in test-vectors/robust/ratchet-v2.json — the state captured after one
recording run of the real handshake — and replays the ready confirmation
plus seven messages per direction through the real Session code paths
against the in-memory relay bound to the manifest's fixed loopback URL.
Every expected value is read from the manifest, never hardcoded here.

ratchet-v2.json is the active ratchet manifest: its positive expectations
are re-pinned byte-identically from ratchet-v1.json (the send path and the
in-order receive path must not change a single byte), while its reordered,
forged, replay, and capacity cases pin the bounded out-of-order state
machine. ratchet-v1.json remains in the directory byte-frozen under
manifest-registry.json hash-integrity consumption, with no behavioral
consumer.

The peer McEliece public key is not duplicated in this manifest: it is the
same recorded keypair published in handshake-v1.json and is pinned here by
its SHA-256 digest, which this consumer verifies before use. If the port is
occupied the test fails rather than skipping.
"""
import base64
import copy
import hashlib
import unittest
from urllib.parse import urlsplit

from deterministic import make_test_hooks
from vector_support import ERROR_TYPES, load_manifest

from lateo_poc import relay
from lateo_poc.client import (
    AuthenticationError,
    DesynchronizationError,
    PendingOverflowError,
    Session,
    decode_blob,
    rpc,
)
from lateo_poc.crypto_core import H256, aead_open, hkdf, unpad
from lateo_poc.serialization import protocol_dumps, protocol_loads


def _public_queue(queue):
    return {"qid": queue["qid"], "write": queue["write"]}


class RatchetVectorTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.manifest = load_manifest("ratchet")
        cls.handshake = load_manifest("handshake")
        cls.initial = cls.manifest["scenario"]["initial_state"]
        cls.relay_url = cls.manifest["scenario"]["relay_url"]
        port = urlsplit(cls.relay_url).port
        cls.server = relay.start(port)
        try:
            cls._verify_peer_kem_digest()
            cls._create_queues()
            cls.hooks = cls._manifest_hooks()
            cls.session_a, cls.session_b = cls._construct_sessions(cls.hooks)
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

    def _expected(self, vector_id):
        for vector in self.manifest["vectors"]:
            if vector["id"] == vector_id:
                return vector
        raise AssertionError(f"unknown vector {vector_id!r}")

    @classmethod
    def _verify_peer_kem_digest(cls):
        """The peer McEliece public key is the one published in
        handshake-v1.json; this manifest pins it by SHA-256 only."""
        payload = cls.handshake["scenario"]["responder"]["static"]["payload"]
        mceliece_pk = bytes.fromhex(payload["mceliece"])
        if (
            hashlib.sha256(mceliece_pk).hexdigest()
            != cls.initial["peer_kem"]["mceliece_pk_sha256"]
        ):
            raise AssertionError(
                "peer McEliece public key does not match its pinned digest"
            )

    @classmethod
    def _create_queues(cls):
        """Register the two pairwise queues exactly as published."""
        queues = (
            cls.initial["initiator"]["recv_queue"],
            cls.initial["responder"]["recv_queue"],
        )
        for queue in queues:
            rpc(
                cls.relay_url,
                "PUT",
                "/q/" + queue["qid"],
                {"write": queue["write"], "read": queue["read"]},
            )

    @classmethod
    def _manifest_hooks(cls):
        """Build test hooks from the manifest material.

        The recorded KEM keypairs are the ones published in handshake-v1.json
        and are deliberately shared by both peers, so the public keys are
        injected from the fixed initial state (sntrup761, published in full)
        and from the handshake manifest's responder bundle (Classic McEliece,
        pinned by digest and not duplicated here).
        """
        material = copy.deepcopy(cls.manifest["material"])
        material["kems"]["sntrup761"]["public_key_hex"] = cls.initial["peer_kem"][
            "sntrup_pk_hex"
        ]
        material["kems"]["Classic-McEliece-6960119"]["public_key_hex"] = (
            cls.handshake["scenario"]["responder"]["static"]["payload"]["mceliece"]
        )
        return make_test_hooks(material)

    @classmethod
    def _construct_sessions(cls, hooks):
        initial = cls.initial
        initiator = initial["initiator"]
        responder = initial["responder"]
        kems = cls.manifest["material"]["kems"]
        peer_kem = initial["peer_kem"]
        mceliece_hex = cls.handshake["scenario"]["responder"]["static"]["payload"][
            "mceliece"
        ]
        session_a = Session(
            relay=cls.relay_url,
            initiator=True,
            root=bytes.fromhex(initial["root_hex"]),
            transcript=bytes.fromhex(initial["transcript_hex"]),
            own_sntrup_sk=bytes.fromhex(kems["sntrup761"]["secret_key_hex"]),
            own_mceliece_sk=bytes.fromhex(
                kems["Classic-McEliece-6960119"]["secret_key_hex"]
            ),
            peer_sntrup_pk=bytes.fromhex(peer_kem["sntrup_pk_hex"]),
            peer_mceliece_pk=bytes.fromhex(mceliece_hex),
            own_dh_sk=bytes.fromhex(initiator["own_dh_sk_hex"]),
            peer_dh_pk=bytes.fromhex(initiator["peer_dh_pk_hex"]),
            send_queue=dict(initiator["send_queue"]),
            recv_queue=dict(initiator["recv_queue"]),
            test_hooks=hooks,
        )
        session_b = Session(
            relay=cls.relay_url,
            initiator=False,
            root=bytes.fromhex(initial["root_hex"]),
            transcript=bytes.fromhex(initial["transcript_hex"]),
            own_sntrup_sk=bytes.fromhex(kems["sntrup761"]["secret_key_hex"]),
            own_mceliece_sk=bytes.fromhex(
                kems["Classic-McEliece-6960119"]["secret_key_hex"]
            ),
            peer_sntrup_pk=bytes.fromhex(peer_kem["sntrup_pk_hex"]),
            peer_mceliece_pk=bytes.fromhex(mceliece_hex),
            own_dh_sk=bytes.fromhex(responder["own_dh_sk_hex"]),
            peer_dh_pk=bytes.fromhex(responder["peer_dh_pk_hex"]),
            send_queue=dict(responder["send_queue"]),
            recv_queue=dict(responder["recv_queue"]),
            test_hooks=hooks,
        )
        return session_a, session_b

    # ------------------------------------------------------------------
    # scenario helpers

    @classmethod
    def _run_positive_scenario(cls):
        session_a, session_b = cls.session_a, cls.session_b
        cls.construction_state = {
            "initiator": {
                "send_chain": session_a.send_chain.hex(),
                "recv_chain": session_a.recv_chain.hex(),
                "own_dh_sk": session_a.own_dh_sk.hex(),
                "peer_dh_pk": session_a.peer_dh_pk.hex(),
                "send_queue": dict(session_a.send_queue),
                "recv_queue": dict(session_a.recv_queue),
                "awaiting_ready": session_a.awaiting_ready,
            },
            "responder": {
                "send_chain": session_b.send_chain.hex(),
                "recv_chain": session_b.recv_chain.hex(),
                "own_dh_sk": session_b.own_dh_sk.hex(),
                "peer_dh_pk": session_b.peer_dh_pk.hex(),
                "send_queue": dict(session_b.send_queue),
                "recv_queue": dict(session_b.recv_queue),
                "awaiting_ready": session_b.awaiting_ready,
            },
        }
        session_b.send_ready()
        cls.ready_blob = session_b.last_ready_blob
        if session_a.poll() != []:
            raise AssertionError("unexpected texts while processing ready")
        cls.chains_after_ready = (
            session_a.send_chain.hex(),
            session_a.recv_chain.hex(),
        )
        cls.sent = {}
        for vector in cls.manifest["vectors"]:
            if vector["operation"] != "send":
                continue
            sender = session_a if vector["input"]["peer"] == "initiator" else session_b
            receiver = session_b if vector["input"]["peer"] == "initiator" else session_a
            chain_before = sender.send_chain
            blob = sender.send(vector["input"]["text"])
            chain_after = sender.send_chain
            received = receiver.poll()
            if received != [vector["input"]["text"]]:
                raise AssertionError(f"{vector['id']}: unexpected texts {received}")
            if receiver.recv_chain != chain_after:
                raise AssertionError(f"{vector['id']}: receiver chain diverged")
            cls.sent[vector["id"]] = {
                "blob": blob,
                "chain_before": chain_before.hex(),
                "chain_after": chain_after.hex(),
                "receiver_chain_after": receiver.recv_chain.hex(),
                "receiver_recv_n": receiver.recv_n,
                "received": received,
            }

    @classmethod
    def _fresh_scenario(cls):
        """Rebuild both sessions from the manifest material on the same relay."""
        hooks = cls._manifest_hooks()
        session_a, session_b = cls._construct_sessions(hooks)
        session_b.send_ready()
        if session_a.poll() != []:
            raise AssertionError("unexpected texts while processing ready")
        return session_a, session_b

    @staticmethod
    def _snapshot(session):
        """The observable session state that a rejection must not change."""
        return {
            "send_chain": (
                session.send_chain.hex() if session.send_chain else None
            ),
            "recv_chain": (
                session.recv_chain.hex() if session.recv_chain else None
            ),
            "send_n": session.send_n,
            "recv_n": session.recv_n,
            "generation": session.generation,
            "need_dh_send": session.need_dh_send,
            "expect_dh_recv": session.expect_dh_recv,
            "own_dh_sk": session.own_dh_sk.hex() if session.own_dh_sk else None,
            "peer_dh_pk": session.peer_dh_pk.hex() if session.peer_dh_pk else None,
            "skipped": {
                **{
                    f"prev:{c}": k.hex()
                    for c, k in session.skipped_keys_prev.items()
                },
                **{
                    f"curr:{c}": k.hex()
                    for c, k in session.skipped_keys_curr.items()
                },
            },
            "pending": sorted(session.pending),
            "digests": len(session.seen_digests),
            "events": list(session.events),
        }

    # ------------------------------------------------------------------
    # positive vectors

    def test_initial_state(self):
        expected = self._expected("ratchet-initial-state")["expected"]
        initiator = self.initial["initiator"]
        responder = self.initial["responder"]
        construction = self.construction_state

        # The constructed sessions held exactly the published fixed initial
        # state, captured before the scenario advanced anything.
        self.assertEqual(
            construction["initiator"]["own_dh_sk"], initiator["own_dh_sk_hex"]
        )
        self.assertEqual(
            construction["initiator"]["peer_dh_pk"], initiator["peer_dh_pk_hex"]
        )
        self.assertEqual(
            construction["initiator"]["send_queue"], initiator["send_queue"]
        )
        self.assertEqual(
            construction["initiator"]["recv_queue"], initiator["recv_queue"]
        )
        self.assertIs(
            construction["initiator"]["awaiting_ready"],
            initiator["awaiting_ready"],
        )
        self.assertEqual(
            construction["responder"]["own_dh_sk"], responder["own_dh_sk_hex"]
        )
        self.assertEqual(
            construction["responder"]["peer_dh_pk"], responder["peer_dh_pk_hex"]
        )
        self.assertEqual(
            construction["responder"]["send_queue"], responder["send_queue"]
        )
        self.assertEqual(
            construction["responder"]["recv_queue"], responder["recv_queue"]
        )
        self.assertIs(
            construction["responder"]["awaiting_ready"],
            responder["awaiting_ready"],
        )

        # The derived state matches the manifest pins; the transcript and the
        # session id never change and are asserted on the live sessions.
        self.assertEqual(
            self.session_a.transcript.hex(), expected["transcript_hex"]
        )
        self.assertEqual(self.session_a.sid.hex(), expected["session_id_hex"])
        self.assertEqual(self.session_b.sid.hex(), expected["session_id_hex"])
        self.assertEqual(
            construction["initiator"]["send_chain"],
            expected["initiator_send_chain_hex"],
        )
        self.assertEqual(
            construction["initiator"]["recv_chain"],
            expected["initiator_recv_chain_hex"],
        )
        self.assertEqual(
            construction["responder"]["send_chain"],
            expected["responder_send_chain_hex"],
        )
        self.assertEqual(
            construction["responder"]["recv_chain"],
            expected["responder_recv_chain_hex"],
        )
        # The initial chains are mirrored between the peers.
        self.assertEqual(
            expected["initiator_send_chain_hex"],
            expected["responder_recv_chain_hex"],
        )
        self.assertEqual(
            expected["initiator_recv_chain_hex"],
            expected["responder_send_chain_hex"],
        )

    def test_ready_sent(self):
        expected = self._expected("ratchet-ready-sent")["expected"]
        self.assertEqual(
            self.ready_blob,
            base64.b64encode(
                bytes.fromhex(expected["ready_envelope_cbor_hex"])
            ).decode("ascii"),
        )
        envelope = decode_blob(self.ready_blob)
        self.assertEqual(envelope["h"], expected["ready_header"])
        ct = bytes.fromhex(envelope["ct"])
        self.assertEqual(ct[:12].hex(), expected["ready_nonce_hex"])
        # The ready key derives from the published root and transcript.
        ready_key = hkdf(
            bytes.fromhex(self.initial["root_hex"]),
            salt=bytes.fromhex(self.initial["transcript_hex"]),
            info=b"lateo/v1/ready-aead",
            length=32,
        )
        body = protocol_loads(
            unpad(aead_open(ready_key, protocol_dumps(expected["ready_header"]), ct))
        )
        self.assertEqual(body, expected["ready_body"])
        self.assertEqual(body["queue"], expected["pairwise_queue"])
        self.assertEqual(
            _public_queue(self.session_b.recv_queue), expected["pairwise_queue"]
        )
        # Sending the confirmation consumed the responder's ready key.
        self.assertIsNone(self.session_b.ready_key)

    def test_ready_processed(self):
        expected = self._expected("ratchet-ready-processed")["expected"]
        initial = self._expected("ratchet-initial-state")["expected"]

        self.assertIs(self.session_a.awaiting_ready, False)
        self.assertIs(expected["initiator_awaiting_ready"], False)
        self.assertIsNone(self.session_a.ready_key)
        self.assertEqual(
            _public_queue(self.session_a.send_queue), expected["pairwise_queue"]
        )
        # The activated pairwise queue is the responder's session inbox and
        # is distinct from the initiator's own receive queue.
        self.assertEqual(
            expected["pairwise_queue"], _public_queue(self.session_b.recv_queue)
        )
        self.assertNotEqual(
            expected["pairwise_queue"]["qid"], self.session_a.recv_queue["qid"]
        )
        # The ready confirmation advances no chain: the chains observed right
        # after processing it equal the construction-time chains.
        self.assertEqual(
            self.chains_after_ready,
            (
                expected["initiator_send_chain_hex"],
                expected["initiator_recv_chain_hex"],
            ),
        )
        self.assertEqual(
            expected["initiator_send_chain_hex"],
            initial["initiator_send_chain_hex"],
        )
        self.assertEqual(
            expected["initiator_recv_chain_hex"],
            initial["initiator_recv_chain_hex"],
        )

    def test_messages(self):
        for vector in self.manifest["vectors"]:
            if vector["operation"] != "send":
                continue
            with self.subTest(vector=vector["id"]):
                inputs, expected = vector["input"], vector["expected"]
                artifacts = self.sent[vector["id"]]
                sender = (
                    self.session_a
                    if inputs["peer"] == "initiator"
                    else self.session_b
                )

                # The sender's chain before the message is pinned by the
                # manifest, and the published envelope round-trips through
                # the real send path.
                self.assertEqual(
                    artifacts["chain_before"], expected["chain_before_hex"]
                )
                self.assertEqual(
                    artifacts["blob"],
                    base64.b64encode(
                        bytes.fromhex(expected["envelope_cbor_hex"])
                    ).decode("ascii"),
                )
                envelope = decode_blob(artifacts["blob"])
                self.assertEqual(envelope["h"], expected["header"])
                ct = bytes.fromhex(envelope["ct"])
                self.assertEqual(ct[:12].hex(), expected["nonce_hex"])

                # Open with the published message key and recover the body.
                plaintext = aead_open(
                    bytes.fromhex(expected["message_key_hex"]),
                    protocol_dumps(expected["header"]),
                    ct,
                )
                self.assertEqual(
                    protocol_loads(unpad(plaintext)), expected["body"]
                )
                self.assertEqual(expected["body"]["text"], inputs["text"])

                # Re-derive the chain transition from the published step
                # inputs with the production KDF methods: an optional DH mix,
                # an optional PQ mix, then the message-key step.
                chain = bytes.fromhex(expected["chain_before_hex"])
                if "dh_public_hex" in expected:
                    chain = sender._mix_dh(
                        chain,
                        bytes.fromhex(expected["dh_secret_hex"]),
                        bytes.fromhex(expected["dh_public_hex"]),
                    )
                if "ct_s_hex" in expected:
                    chain = sender._mix_pq(
                        chain,
                        expected["n"],
                        bytes.fromhex(expected["ct_s_hex"]),
                        bytes.fromhex(expected.get("ct_m_hex", "")),
                        bytes.fromhex(expected["ss_s_hex"]),
                        bytes.fromhex(expected.get("ss_m_hex", "")),
                    )
                message_key, next_chain = Session._message_keys(chain)
                self.assertEqual(
                    message_key.hex(), expected["message_key_hex"]
                )
                self.assertEqual(
                    next_chain.hex(), expected["chain_after_hex"]
                )

                # Recorded state after the exchange: both peers held the
                # same new chain for this direction and the plaintext was
                # recovered by the receiver through the real poll path.
                self.assertEqual(
                    artifacts["chain_after"], expected["chain_after_hex"]
                )
                self.assertEqual(
                    artifacts["receiver_chain_after"], expected["chain_after_hex"]
                )
                self.assertEqual(
                    artifacts["received"], [inputs["text"]]
                )
                self.assertEqual(artifacts["receiver_recv_n"], expected["n"])

    def test_final_state(self):
        expected = self._expected("ratchet-final-state")["expected"]
        self.assertEqual(
            self.session_a.send_chain.hex(), expected["initiator_send_chain_hex"]
        )
        self.assertEqual(
            self.session_a.recv_chain.hex(), expected["initiator_recv_chain_hex"]
        )
        self.assertEqual(
            self.session_b.send_chain.hex(), expected["responder_send_chain_hex"]
        )
        self.assertEqual(
            self.session_b.recv_chain.hex(), expected["responder_recv_chain_hex"]
        )
        # Mirrored final chains.
        self.assertEqual(
            expected["initiator_send_chain_hex"],
            expected["responder_recv_chain_hex"],
        )
        self.assertEqual(
            expected["initiator_recv_chain_hex"],
            expected["responder_send_chain_hex"],
        )
        self.assertEqual(
            (self.session_a.send_n, self.session_a.recv_n),
            (
                expected["initiator_counters"]["send_n"],
                expected["initiator_counters"]["recv_n"],
            ),
        )
        self.assertEqual(
            (self.session_b.send_n, self.session_b.recv_n),
            (
                expected["responder_counters"]["send_n"],
                expected["responder_counters"]["recv_n"],
            ),
        )

    def test_recorded_kem_material_exactly_consumed(self):
        # Exactly the recorded encapsulations are used: the four sntrup761
        # and two Classic McEliece refreshes, and no hidden KEM operation.
        self.hooks.kem.assert_exhausted()

    # ------------------------------------------------------------------
    # receive, reordered, and forged vectors

    def test_receive_and_reordered_vectors(self):
        """Consume every remaining manifest vector; none may be skipped.

        The `receive` vectors are self-contained fresh replays of the
        ordered scenario. The `receive_reordered` vectors drive one fresh
        replay per case: the listed envelopes are sent through the real send
        path (each asserted byte-identical to its published envelope), then
        the step list delivers, redelivers, forges, or seeds, with every
        expectation read from the manifest.
        """
        for vector in self.manifest["vectors"]:
            operation = vector["operation"]
            if operation not in {"receive", "receive_reordered"}:
                continue
            with self.subTest(vector=vector["id"]):
                if operation == "receive":
                    self._run_receive_vector(vector)
                else:
                    self._run_reordered_vector(vector)

    def _run_receive_vector(self, vector):
        expected = vector["expected"]
        if "redeliver" in vector["input"]:
            first = self._expected("ratchet-message-a1")
            session_a, session_b = self._fresh_scenario()
            blob = session_a.send(first["input"]["text"])
            # The fresh replay reproduces the published envelope verbatim.
            self.assertEqual(
                blob,
                base64.b64encode(
                    bytes.fromhex(first["expected"]["envelope_cbor_hex"])
                ).decode("ascii"),
            )
            self.assertEqual(session_b.poll(), [first["input"]["text"]])
            before = self._snapshot(session_b)
            self._post_to_receiver(session_b, blob)
            with self.assertRaises(ERROR_TYPES[expected["error"]]):
                session_b.poll()
            # The rejected redelivery leaves the session state unchanged.
            self.assertEqual(self._snapshot(session_b), before)
        else:
            raise AssertionError(
                f"unhandled receive input {vector['input']!r}"
            )

    def _post_to_receiver(self, session, blob):
        rpc(
            self.relay_url,
            "POST",
            "/q/" + session.recv_queue["qid"],
            {"blob": blob},
            token=session.recv_queue["write"],
        )

    def _flush_receiver(self, session):
        # Harness-side relay order control: consume the queue so that the
        # next poll sees exactly the envelope the case chooses to deliver.
        rpc(
            self.relay_url,
            "GET",
            "/q/" + session.recv_queue["qid"],
            token=session.recv_queue["read"],
        )

    def _assert_state_pins(self, session, pins):
        merged = {
            **session.skipped_keys_prev,
            **session.skipped_keys_curr,
        }
        attributes = {
            "pending_counters": sorted(session.pending),
            "recv_chain_cleared": session.recv_chain is None,
        }
        for key, value in pins.items():
            if key == "skipped_keys_hex":
                self.assertEqual(
                    {
                        str(counter): key_hex.hex()
                        for counter, key_hex in merged.items()
                    },
                    value,
                )
            elif key == "skipped_keys_count":
                self.assertEqual(len(merged), value)
            elif key in attributes:
                self.assertEqual(attributes[key], value, key)
            else:
                self.assertEqual(getattr(session, key), value, key)

    def _assert_events_pins(self, session, events):
        for event in events:
            self.assertIn(event, session.events)

    def _run_reordered_vector(self, vector):
        inputs, expected = vector["input"], vector["expected"]
        self.assertEqual(len(inputs["steps"]), len(expected["steps"]))
        session_a, session_b = self._fresh_scenario()
        sent = {}
        for vid in inputs["send"]:
            published = self._expected(vid)
            blob = session_a.send(published["input"]["text"])
            # The fresh replay reproduces the published envelope verbatim:
            # the send path and its wire bytes are unchanged.
            self.assertEqual(
                blob,
                base64.b64encode(
                    bytes.fromhex(published["expected"]["envelope_cbor_hex"])
                ).decode("ascii"),
            )
            sent[vid] = blob
        for index, step in enumerate(inputs["steps"]):
            pins = expected["steps"][index]
            with self.subTest(step=index):
                if "deliver" in step:
                    self._flush_receiver(session_b)
                    self._post_to_receiver(session_b, sent[step["deliver"]])
                    self.assertEqual(session_b.poll(), pins["texts"])
                    if "state" in pins:
                        self._assert_state_pins(session_b, pins["state"])
                    if "events_contains" in pins:
                        self._assert_events_pins(
                            session_b, pins["events_contains"]
                        )
                elif "redeliver" in step:
                    self._flush_receiver(session_b)
                    self._post_to_receiver(
                        session_b, sent[step["redeliver"]]
                    )
                    with self.assertRaises(ERROR_TYPES[pins["error"]]):
                        session_b.poll()
                elif "post_forged" in step:
                    blob = base64.b64encode(
                        bytes.fromhex(inputs["forged_envelope_cbor_hex"])
                    ).decode("ascii")
                    before = self._snapshot(session_b)
                    self._flush_receiver(session_b)
                    self._post_to_receiver(session_b, blob)
                    with self.assertRaises(ERROR_TYPES[pins["error"]]):
                        session_b.poll()
                    if pins.get("state_unchanged"):
                        # The failed forged derivation left the session
                        # byte-identical, event log included.
                        self.assertEqual(self._snapshot(session_b), before)
                    else:
                        self._assert_state_pins(session_b, pins["state"])
                        if "events_contains" in pins:
                            self._assert_events_pins(
                                session_b, pins["events_contains"]
                            )
                elif "seed_skipped_keys" in step:
                    seed = step["seed_skipped_keys"]
                    for i in range(seed["count"]):
                        counter = seed["first_counter"] + i
                        session_b.skipped_keys_curr[counter] = H256(
                            b"lateo/test-only/skipped-seed"
                            + bytes.fromhex(seed["key_hex"])
                            + counter.to_bytes(8, "big")
                        )
                else:
                    self.fail(f"unknown reordered step {step!r}")

    def test_pending_overflow_category_is_registered(self):
        # The extended public error taxonomy is wired into the vector
        # support so that pending-store-overflow and message-desynchronized
        # remain consumable categories (design §17).
        self.assertIs(
            ERROR_TYPES["pending-store-overflow"], PendingOverflowError
        )
        self.assertIs(
            ERROR_TYPES["message-desynchronized"],
            DesynchronizationError,
        )
        self.assertIs(
            ERROR_TYPES["message-authentication-failed"],
            AuthenticationError,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
