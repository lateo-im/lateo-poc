"""Repeatable protocol-logic coverage using explicit test-only hooks."""
import hashlib
import unittest

from deterministic import load_fixture, make_test_hooks
from lateo_poc import relay
from lateo_poc.client import Client
from lateo_poc.serialization import protocol_dumps


class DeterministicProtocolTests(unittest.TestCase):
    @staticmethod
    def _digest(value: dict) -> str:
        return hashlib.sha256(protocol_dumps(value)).hexdigest()

    def _run_scenario(self, base: str) -> dict:
        hooks = make_test_hooks(load_fixture())
        alice = Client("Alice-deterministic", base, opk_count=2, test_hooks=hooks)
        bob = Client("Bob-deterministic", base, opk_count=2, test_hooks=hooks)

        session_a = alice.initiate(bob.link, "deterministic init")
        accepted = bob.accept_next()
        self.assertEqual(len(accepted), 1)
        session_b, first_text = accepted[0]
        self.assertEqual(first_text, "deterministic init")
        self.assertEqual(session_a.transcript, session_b.transcript)
        self.assertEqual(session_a.sid, session_b.sid)
        self.assertIsNotNone(session_a.ready_key)
        self.assertIsNone(session_b.ready_key)
        self.assertEqual(session_a.send_chain, session_b.recv_chain)
        self.assertEqual(session_a.recv_chain, session_b.send_chain)

        handshake = {
            "transcript_hex": session_a.transcript.hex(),
            "session_id_hex": session_a.sid.hex(),
            "ready_key_hex": session_a.ready_key.hex(),
            "alice_send_chain_hex": session_a.send_chain.hex(),
            "alice_recv_chain_hex": session_a.recv_chain.hex(),
        }
        init_blob = session_a.last_init_blob
        self.assertEqual(session_a.poll(), [])
        ready_blob = session_b.last_ready_blob

        texts_a = [f"deterministic A{i}" for i in range(1, 7)]
        blobs_a = [session_a.send(text) for text in texts_a]
        self.assertEqual(session_b.poll(), texts_a)
        texts_b = [f"deterministic B{i}" for i in range(1, 7)]
        blobs_b = [session_b.send(text) for text in texts_b]
        self.assertEqual(session_a.poll(), texts_b)

        self.assertEqual(session_a.send_chain, session_b.recv_chain)
        self.assertEqual(session_a.recv_chain, session_b.send_chain)
        self.assertEqual((session_a.send_n, session_a.recv_n), (6, 6))
        self.assertEqual((session_b.send_n, session_b.recv_n), (6, 6))
        hooks.kem.assert_exhausted()

        return {
            "alice_static_sha256": self._digest(alice.static),
            "bob_static_sha256": self._digest(bob.static),
            "alice_link": alice.link,
            "bob_link": bob.link,
            "handshake": handshake,
            "init_blob": init_blob,
            "ready_blob": ready_blob,
            "alice_messages": blobs_a,
            "bob_messages": blobs_b,
            "final_state": {
                "alice_send_chain_hex": session_a.send_chain.hex(),
                "alice_recv_chain_hex": session_a.recv_chain.hex(),
                "alice_events": session_a.events,
                "bob_events": session_b.events,
            },
        }

    def test_fixed_inputs_repeat_handshake_and_bidirectional_envelopes(self):
        server = relay.start(0)
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            first = self._run_scenario(base)
            with server.state.lock:
                server.state.bundles.clear()
                server.state.queues.clear()
            second = self._run_scenario(base)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(first, second)
        self.assertEqual(len(first["alice_messages"]), 6)
        self.assertEqual(len(first["bob_messages"]), 6)


if __name__ == "__main__":
    unittest.main(verbosity=2)
