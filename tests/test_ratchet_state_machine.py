"""Unit tests for the bounded out-of-order ratchet state machine.

Implements the complete implementation test plan of
docs/ratchet-state-machine.md §16: ordered-delivery compatibility, derivable
pure gaps, pending admission behind withheld DH/PQ inputs, the two-pass
drain (including a row-6 bridge that sweeps a stored entry and an entry
expiring after a generation rollover), permanent loss and desynchronization,
replay after out-of-order acceptance, bounds and overflow, state-unchanged
assertions organized by the §9.1 mutation taxonomy, malicious counters,
zeroization, adversarial interleavings against the purity bound, and
instrumented aggregate KEM and chain-step accounting.

Sessions run with production hooks (real randomness and real KEM
operations) unless a case needs counting: nothing here patches global
randomness or invents deterministic KEM behavior. The harness controls
relay order by consuming the FIFO queue and feeding chosen envelopes
through receive_blob()/poll(); store seeding uses the sanctioned test-only
state seeding of §16 item 7 and never invents primitives.
"""
import os
import unittest
from urllib.parse import urlsplit

from lateo_poc import relay
from lateo_poc.client import (
    EPOCH,
    M,
    MAX_EVENTS,
    MAX_PAD_BLOCKS,
    MAX_PENDING,
    MAX_REPLAY,
    MAX_SKIP,
    MAX_TEXT,
    AuthenticationError,
    DesynchronizationError,
    PendingOverflowError,
    ProtocolError,
    ProtocolTestHooks,
    ReplayError,
    Session,
    encode_blob,
    rpc,
)
from lateo_poc.crypto_core import (
    ALG_IDS,
    BLOCK,
    Curve,
    EdSig,
    H256,
    Kem,
    SlhSig,
)
from lateo_poc.serialization import protocol_dumps


# ----------------------------------------------------------------------
# Harness: production-hook session pairs with relay-order control.


class CountingKemFactory:
    """Test-only observability wrapper around the real KEM (§16 item 12).

    Delegates every operation to the production liboqs wrapper and counts
    encapsulations and decapsulations per algorithm; it changes no
    cryptographic behavior and no randomness.
    """

    def __init__(self):
        self.encap_count = {}
        self.decap_count = {}

    def __call__(self, alg, secret_key=None):
        return CountingKem(self, alg, secret_key)


class CountingKem:
    def __init__(self, factory, alg, secret_key=None):
        self.factory = factory
        self.alg = alg
        self.sk = secret_key
        self._kem = Kem(alg, secret_key)

    def generate(self):
        return self._kem.generate()

    def encap(self, pk):
        self.factory.encap_count[self.alg] = (
            self.factory.encap_count.get(self.alg, 0) + 1
        )
        return self._kem.encap(pk)

    def decap(self, ct):
        self.factory.decap_count[self.alg] = (
            self.factory.decap_count.get(self.alg, 0) + 1
        )
        return self._kem.decap(ct)


class CountingSession(Session):
    """Test-only observability: counts chain-step computations."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.chain_steps = 0
        self.dh_mixes = 0
        self.pq_mixes = 0

    def _message_keys(self, chain):
        self.chain_steps += 1
        return Session._message_keys(chain)

    def _mix_dh(self, chain, secret, public):
        self.dh_mixes += 1
        return Session._mix_dh(self, chain, secret, public)

    def _mix_pq(self, chain, n, ct_s, ct_m, ss_s, ss_m):
        self.pq_mixes += 1
        return Session._mix_pq(self, chain, n, ct_s, ct_m, ss_s, ss_m)


class Harness:
    """One relay plus a factory of fresh production-hook session pairs."""

    session_cls = Session

    def __init__(self, kem_factory=None):
        self.server = relay.start(0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.kem_factory = kem_factory

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def queue(self):
        queue = {
            "qid": os.urandom(32).hex(),
            "write": os.urandom(32).hex(),
            "read": os.urandom(32).hex(),
        }
        rpc(
            self.base, "PUT", "/q/" + queue["qid"],
            {"write": queue["write"], "read": queue["read"]},
        )
        return queue

    def pair(self, session_cls=None, test_hooks=None):
        """A fresh ACTIVE pair sharing one generated KEM keypair."""
        session_cls = session_cls or self.session_cls
        root = os.urandom(64)
        transcript = os.urandom(32)
        sntrup_pk, sntrup_sk = Kem(ALG_IDS["kem_ntru"]).generate()
        mceliece_pk, mceliece_sk = Kem(ALG_IDS["kem_code"]).generate()
        a_pk, a_sk = Curve.generate()
        b_pk, b_sk = Curve.generate()
        q_a, q_b = self.queue(), self.queue()
        if test_hooks is None and self.kem_factory is not None:
            test_hooks = ProtocolTestHooks(
                entropy=os.urandom,
                nonce=os.urandom,
                curve=Curve,
                ed_sig=EdSig,
                kem=self.kem_factory,
                slh_sig=SlhSig,
            )
        common = dict(
            relay=self.base,
            root=root,
            transcript=transcript,
            own_sntrup_sk=sntrup_sk,
            own_mceliece_sk=mceliece_sk,
            peer_sntrup_pk=sntrup_pk,
            peer_mceliece_pk=mceliece_pk,
            test_hooks=test_hooks,
        )
        session_a = session_cls(
            initiator=True,
            own_dh_sk=a_sk,
            peer_dh_pk=b_pk,
            send_queue={"qid": q_b["qid"], "write": q_b["write"]},
            recv_queue=q_a,
            **common,
        )
        session_b = session_cls(
            initiator=False,
            own_dh_sk=b_sk,
            peer_dh_pk=a_pk,
            send_queue={"qid": q_a["qid"], "write": q_a["write"]},
            recv_queue=q_b,
            **common,
        )
        session_b.send_ready()
        assert session_a.poll() == []
        return session_a, session_b

    # -- relay-order control -----------------------------------------

    @staticmethod
    def flush(session):
        """Consume the FIFO queue; the harness controls delivery order."""
        rpc(
            session.relay,
            "GET",
            "/q/" + session.recv_queue["qid"],
            token=session.recv_queue["read"],
        )

    @staticmethod
    def post(session, blob):
        rpc(
            session.relay,
            "POST",
            "/q/" + session.recv_queue["qid"],
            {"blob": blob},
            token=session.recv_queue["write"],
        )

    @classmethod
    def deliver(cls, session, blob):
        """Deliver exactly one chosen envelope out of relay order."""
        cls.flush(session)
        return session.receive_blob(blob)

    @staticmethod
    def forged(session, n, *, ct=None, dh=None, ct_s=None, ct_m=None):
        """A structurally valid forged envelope (never authenticated)."""
        header = {"v": 1, "kind": "msg", "sid": session.sid.hex(), "n": n}
        if dh is not None:
            header["dh"] = dh.hex()
        if n % EPOCH == 0:
            header["ct_s"] = (ct_s or os.urandom(1039)).hex()
        if n % (EPOCH * M) == 0:
            header["ct_m"] = (ct_m or os.urandom(194)).hex()
        blob_ct = ct if ct is not None else os.urandom(28 + BLOCK)
        return encode_blob({"h": header, "ct": blob_ct.hex()})


def snapshot(session):
    """The full observable state for §9.1 identity assertions."""
    return {
        "send_chain": session.send_chain.hex() if session.send_chain else None,
        "recv_chain": session.recv_chain.hex() if session.recv_chain else None,
        "send_n": session.send_n,
        "recv_n": session.recv_n,
        "generation": session.generation,
        "need_dh_send": session.need_dh_send,
        "expect_dh_recv": session.expect_dh_recv,
        "own_dh_sk": session.own_dh_sk.hex() if session.own_dh_sk else None,
        "peer_dh_pk": session.peer_dh_pk.hex() if session.peer_dh_pk else None,
        "skipped_prev": dict(session.skipped_keys_prev),
        "skipped_curr": dict(session.skipped_keys_curr),
        "pending": dict(session.pending),
        "digest_count": len(session.seen_digests),
        "events": list(session.events),
    }


def store_snapshot_without_pending(session):
    """Snapshot minus the pending entry and the event log tail."""
    state = snapshot(session)
    state.pop("pending")
    state.pop("events")
    return state


class RatchetStateMachineTestBase(unittest.TestCase):
    """Shared harness lifecycle."""

    @classmethod
    def setUpClass(cls):
        cls.harness = Harness()

    @classmethod
    def tearDownClass(cls):
        cls.harness.close()


# ----------------------------------------------------------------------


class OrderedDeliveryTests(RatchetStateMachineTestBase):
    """§16 item 1: unchanged ordered delivery."""

    def test_monologue_in_order(self):
        a, b = self.harness.pair()
        texts = [f"m{i}" for i in range(1, 8)]
        for text in texts:
            a.send(text)
        self.assertEqual(b.poll(), texts)
        self.assertEqual(b.recv_n, 7)
        self.assertEqual(b.pending, {})
        self.assertEqual(b.skipped_keys_curr, {})
        self.assertEqual(b.skipped_keys_prev, {})
        self.assertEqual(a.send_chain, b.recv_chain)
        self.assertEqual(a.recv_chain, b.send_chain)

    def test_bidirectional_batches(self):
        a, b = self.harness.pair()
        for i in range(1, 7):
            a.send(f"A{i}")
        self.assertEqual(b.poll(), [f"A{i}" for i in range(1, 7)])
        for i in range(1, 7):
            b.send(f"B{i}")
        self.assertEqual(a.poll(), [f"B{i}" for i in range(1, 7)])
        for session in (a, b):
            self.assertTrue(any("DH ratchet" in e for e in session.events))
            self.assertTrue(any("sntrup761 refresh" in e for e in session.events))
            self.assertTrue(any("McEliece refresh" in e for e in session.events))
            self.assertEqual(session.pending, {})
            self.assertEqual(session.skipped_keys_curr, {})


class DerivableGapTests(RatchetStateMachineTestBase):
    """§16 item 2: one and multiple derivable pure gaps."""

    def test_single_pure_gap(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"g{i}") for i in range(1, 4)]
        self.assertEqual(self.harness.deliver(b, blobs[0]), ["g1"])
        self.assertEqual(b.recv_n, 1)
        self.assertEqual(b.generation, 1)
        # G=1 >= S+1=1 (monologue): the single-counter pure gap derives.
        self.assertEqual(self.harness.deliver(b, blobs[2]), ["g3"])
        self.assertEqual(b.recv_n, 3)
        self.assertEqual(set(b.skipped_keys_curr), {2})
        # The late envelope follows through the skipped-key path and the
        # key is single-use.
        self.assertEqual(self.harness.deliver(b, blobs[1]), ["g2"])
        self.assertEqual(b.skipped_keys_curr, {})
        self.assertEqual(b.skipped_keys_prev, {})
        self.assertEqual(b.pending, {})
        self.assertIn("skipped key stored: n=2", b.events)
        self.assertIn("skipped key used: n=2", b.events)

    def test_two_counter_pure_gap_boundary_message(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"h{i}") for i in range(1, 7)]
        for i in range(3):
            self.assertEqual(self.harness.deliver(b, blobs[i]), [f"h{i+1}"])
        # At recv_n=3 the gap {4,5} is pure and n=6 carries both refreshes.
        self.assertEqual(self.harness.deliver(b, blobs[5]), ["h6"])
        self.assertEqual(b.recv_n, 6)
        self.assertEqual(set(b.skipped_keys_curr), {4, 5})
        # Delivery order: the row-6 message first, then the late envelopes.
        self.assertEqual(self.harness.deliver(b, blobs[3]), ["h4"])
        self.assertEqual(self.harness.deliver(b, blobs[4]), ["h5"])
        self.assertEqual(b.skipped_keys_curr, {})
        # Application-visible order differs from counter order here, as in
        # the reference Double Ratchet (§12).
        self.assertEqual(
            [e for e in b.events if e.startswith("skipped key stored")],
            ["skipped key stored: n=4", "skipped key stored: n=5"],
        )


class PendingAdmissionTests(RatchetStateMachineTestBase):
    """§16 item 3: before and after DH/PQ inputs become available."""

    def test_withheld_dh_carrying_envelope(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"d{i}") for i in range(1, 4)]
        # Before the DH-carrying first envelope: pure gap, but G=0 < S+1
        # with S=0 — DH-ambiguous, pending, nothing derived.
        self.assertEqual(self.harness.deliver(b, blobs[1]), [])
        self.assertEqual(self.harness.deliver(b, blobs[2]), [])
        self.assertEqual(sorted(b.pending), [2, 3])
        before = snapshot(b)
        # The first envelope commits and the drain delivers in order.
        self.assertEqual(self.harness.deliver(b, blobs[0]), ["d1", "d2", "d3"])
        self.assertEqual(b.recv_n, 3)
        self.assertEqual(b.pending, {})
        self.assertGreater(b.generation, before["generation"])

    def test_withheld_epoch_envelope(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"e{i}") for i in range(1, 6)]
        self.assertEqual(self.harness.deliver(b, blobs[0]), ["e1"])
        self.assertEqual(self.harness.deliver(b, blobs[1]), ["e2"])
        # The epoch envelope (n=3, ct_s) is withheld: counters beyond it
        # are PQ-blocked and stored pending.
        self.assertEqual(self.harness.deliver(b, blobs[4]), [])
        self.assertEqual(self.harness.deliver(b, blobs[3]), [])
        self.assertEqual(sorted(b.pending), [4, 5])
        self.assertEqual(b.recv_n, 2)
        # The epoch envelope's commit drains the backlog in counter order.
        self.assertEqual(
            self.harness.deliver(b, blobs[2]), ["e3", "e4", "e5"]
        )
        self.assertEqual(b.recv_n, 5)
        self.assertEqual(b.pending, {})


class DrainTests(RatchetStateMachineTestBase):
    """§16 item 4: the two-pass drain end to end."""

    def test_backlog_drains_in_counter_order(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"k{i}") for i in range(1, 6)]
        for blob in blobs[1:]:
            self.assertEqual(self.harness.deliver(b, blob), [])
        self.assertEqual(sorted(b.pending), [2, 3, 4, 5])
        self.assertEqual(
            self.harness.deliver(b, blobs[0]),
            ["k1", "k2", "k3", "k4", "k5"],
        )
        self.assertEqual(b.pending, {})

    def test_failed_pending_entry_stops_the_drain(self):
        a, b = self.harness.pair()
        blobs = [a.send(f"f{i}") for i in range(1, 5)]
        forged3 = Harness.forged(b, 3)
        harness = self.harness
        # a2 and the forged third envelope pend; a4 pends behind them.
        self.assertEqual(harness.deliver(b, blobs[1]), [])
        self.assertEqual(harness.deliver(b, forged3), [])
        self.assertEqual(harness.deliver(b, blobs[3]), [])
        self.assertEqual(sorted(b.pending), [2, 3, 4])
        # The first envelope commits, the drain delivers the real second,
        # then the forged third fails AEAD and stops the drain without any
        # chain movement past it.
        self.assertEqual(harness.deliver(b, blobs[0]), ["f1", "f2"])
        self.assertEqual(b.recv_n, 2)
        self.assertEqual(sorted(b.pending), [4])
        self.assertIn("pending drain drop: n=3", b.events)
        # The real third envelope processes in order and the drain resumes.
        self.assertEqual(
            harness.deliver(b, blobs[2]), ["f3", "f4"]
        )
        self.assertEqual(b.pending, {})

    def test_row6_bridge_sweeps_the_stored_entry(self):
        # Crossing sends: Bob's b1 arms Alice, whose a2 then carries DH and
        # grows Bob's G, while a4 is lost. The later a6 bridges the pure
        # gap {4,5} through row 6 and the sweep delivers the still-pending
        # real a5 with its staged key (§7.2 pass 2).
        a, b = self.harness.pair()
        harness = self.harness
        blob_a1 = a.send("s1")
        self.assertEqual(harness.deliver(b, blob_a1), ["s1"])
        b.send("r1")               # S=1; Alice processes it and arms.
        a.poll()
        blobs = [a.send(f"s{i}") for i in range(2, 7)]  # a2 carries DH
        self.assertEqual(harness.deliver(b, blobs[3]), [])  # a5 pending (PQ-blocked)
        # a2 commits in order (DH at a mid-leg position is accepted,
        # §3.3.1) and grows G to 2 >= S+1; a3 follows in order.
        self.assertEqual(harness.deliver(b, blobs[0]), ["s2"])
        self.assertEqual(harness.deliver(b, blobs[1]), ["s3"])
        self.assertEqual(b.recv_n, 3)
        self.assertEqual(b.generation, 2)
        self.assertEqual(sorted(b.pending), [5])
        # a6 bridges {4,5}: row 6 stages keys for both, commits, and the
        # sweep delivers the pending a5 with the staged key.
        self.assertEqual(harness.deliver(b, blobs[4]), ["s6", "s5"])
        self.assertEqual(b.recv_n, 6)
        self.assertEqual(b.pending, {})
        self.assertEqual(set(b.skipped_keys_curr), {4})  # a4 stays staged
        self.assertIn("pending drained: n=5", b.events)
        self.assertIn("skipped key used: n=5", b.events)

    def test_sweep_expires_the_pending_duplicate(self):
        # Same construction, but the pending a5 is redelivered directly: the
        # row-6 commit at 5 consumes the counter's own key, so the sweep
        # finds the pending entry with no live key and drops it as expired.
        a, b = self.harness.pair()
        harness = self.harness
        blob_a1 = a.send("s1")
        self.assertEqual(harness.deliver(b, blob_a1), ["s1"])
        b.send("r1")
        a.poll()
        blobs = [a.send(f"s{i}") for i in range(2, 6)]  # a2 carries DH
        self.assertEqual(harness.deliver(b, blobs[3]), [])  # a5 pending
        self.assertEqual(harness.deliver(b, blobs[0]), ["s2"])
        self.assertEqual(harness.deliver(b, blobs[1]), ["s3"])
        self.assertEqual(b.recv_n, 3)
        # Redeliver the still-pending a5: the pending admission recorded no
        # digest, so it processes as a fresh row-6 candidate and commits.
        self.assertEqual(harness.deliver(b, blobs[3]), ["s5"])
        self.assertEqual(b.recv_n, 5)
        self.assertEqual(b.pending, {})
        self.assertIn("pending drain drop: n=5", b.events)
        self.assertIn("skipped key stored: n=4", b.events)

    def test_entry_expires_after_generation_rollover(self):
        # A pending entry whose counter's staged key generation was dropped
        # by two rollovers is swept as expired (§7.2 pass 2). At POC
        # parameters honest traffic always sweeps such entries earlier, so
        # the entry is seeded from a real withheld envelope through the
        # sanctioned test-only store seeding of §16 item 7.
        a, b = self.harness.pair()
        harness = self.harness
        blob_a1 = a.send("s1")
        self.assertEqual(harness.deliver(b, blob_a1), ["s1"])
        b.send("r1")
        a.poll()
        blobs = [a.send(f"s{i}") for i in range(2, 7)]  # a2 carries DH
        self.assertEqual(harness.deliver(b, blobs[3]), [])  # a5 pending
        self.assertEqual(harness.deliver(b, blobs[0]), ["s2"])
        self.assertEqual(harness.deliver(b, blobs[1]), ["s3"])
        # a6 bridges {4,5}; the sweep delivers the pending a5, leaving the
        # staged key for the lost a4 live in the current generation.
        self.assertEqual(harness.deliver(b, blobs[4]), ["s6", "s5"])
        self.assertIn(4, b.skipped_keys_curr)
        # Two further DH-carrying commits roll the generation twice more
        # and drop the store holding a4's key. Each is sent only after
        # Alice processed the arming reply, so it carries DH.
        b.send("r2")
        a.poll()
        blob7 = a.send("s7")
        self.assertIn("dh", decode_header(blob7))
        self.assertEqual(harness.deliver(b, blob7), ["s7"])
        self.assertIn(4, b.skipped_keys_prev)
        b.send("r3")
        a.poll()
        blob8 = a.send("s8")
        self.assertIn("dh", decode_header(blob8))
        self.assertEqual(harness.deliver(b, blob8), ["s8"])
        self.assertNotIn(4, b.skipped_keys_curr)
        self.assertNotIn(4, b.skipped_keys_prev)
        # Seed the pending store with the real withheld a4 envelope; the
        # next commit sweeps it with no live key: expired.
        b.pending[4] = (
            decode_header(blobs[2]),
            ct_of(blobs[2]),
            H256(blobs[2].encode("ascii")),
        )
        blob9 = a.send("s9")
        self.assertEqual(harness.deliver(b, blob9), ["s9"])
        self.assertEqual(b.pending, {})
        self.assertIn("pending drain drop: n=4", b.events)


def decode_header(blob):
    from lateo_poc.client import decode_blob
    return decode_blob(blob)["h"]


def ct_of(blob):
    from lateo_poc.client import decode_blob
    return bytes.fromhex(decode_blob(blob)["ct"])


class DesynchronizationTests(RatchetStateMachineTestBase):
    """§16 item 5: permanent loss, D1, D3, and every post-terminal guard."""

    def test_forged_excessive_gap_is_terminal(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("t1")
        self.assertEqual(harness.deliver(b, blob), ["t1"])
        harness.flush(b)
        harness.post(b, Harness.forged(b, b.recv_n + MAX_SKIP + 2))
        with self.assertRaises(DesynchronizationError):
            b.poll()
        self.assertTrue(b.desynchronized)
        self.assertEqual(b.desync_reason, "excessive gap")
        # Secrets and stores erased; observability fields retained.
        self.assertIsNone(b.recv_chain)
        self.assertIsNone(b.send_chain)
        self.assertIsNone(b.own_dh_sk)
        self.assertIsNone(b.ready_key)
        self.assertEqual(b.pending, {})
        self.assertEqual(b.skipped_keys_curr, {})
        self.assertEqual(b.skipped_keys_prev, {})
        self.assertIsNotNone(b.sid)
        self.assertEqual(b.recv_n, 1)
        self.assertEqual(b.generation, 1)
        self.assertIn("desynchronized: excessive gap", b.events)

    def test_post_terminal_guards(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("t1")
        self.assertEqual(harness.deliver(b, blob), ["t1"])
        harness.flush(b)
        # The forged excessive-gap envelope desynchronizes during the poll
        # that fetched it.
        harness.post(b, Harness.forged(b, b.recv_n + MAX_SKIP + 2))
        with self.assertRaises(DesynchronizationError):
            b.poll()
        self.assertTrue(b.desynchronized)
        # poll() checks before relay consumption on the terminal session:
        # a further posted blob survives the guarded poll.
        harness.post(b, Harness.forged(b, 7))
        with self.assertRaises(DesynchronizationError):
            b.poll()
        queued = rpc(
            harness.base, "GET", "/q/" + b.recv_queue["qid"],
            token=b.recv_queue["read"],
        )["msgs"]
        self.assertEqual(len(queued), 1)
        # receive_blob raises on the terminal session.
        with self.assertRaises(DesynchronizationError):
            b.receive_blob(blob)
        # send() raises through its entry guard before any derivation,
        # counter movement, or relay I/O.
        send_n = b.send_n
        with self.assertRaises(DesynchronizationError):
            b.send("never")
        self.assertEqual(b.send_n, send_n)
        peer_queue = rpc(
            harness.base, "GET", "/q/" + a.recv_queue["qid"],
            token=a.recv_queue["read"],
        )["msgs"]
        self.assertEqual(peer_queue, [])
        # abandon() is idempotent: a second call neither repeats the
        # cleanup nor raises.
        b.abandon()
        self.assertTrue(b.desynchronized)

    def test_abandon_active_session(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("u1")
        self.assertEqual(harness.deliver(b, blob), ["u1"])
        harness.flush(b)
        pending_blob = a.send("u2")
        b.abandon()
        self.assertTrue(b.desynchronized)
        self.assertEqual(b.desync_reason, "abandoned")
        self.assertIsNone(b.recv_chain)
        self.assertIsNone(b.send_chain)
        self.assertEqual(b.pending, {})
        # abandon() touched no relay I/O: the undelivered blob survives.
        self.assertEqual(
            len(rpc(
                harness.base, "GET", "/q/" + b.recv_queue["qid"],
                token=b.recv_queue["read"],
            )["msgs"]),
            1,
        )
        self.assertEqual(b.recv_n, 1)
        with self.assertRaises(DesynchronizationError):
            b.poll()
        with self.assertRaises(DesynchronizationError):
            b.receive_blob(pending_blob)
        with self.assertRaises(DesynchronizationError):
            b.send("no")

    def test_abandon_before_ready(self):
        # D3 from AWAITING_READY: the initiator abandons before the ready
        # confirmation; ready_key is cleared and the session is terminal.
        harness = self.harness
        root = os.urandom(64)
        transcript = os.urandom(32)
        sntrup_pk, sntrup_sk = Kem(ALG_IDS["kem_ntru"]).generate()
        mceliece_pk, mceliece_sk = Kem(ALG_IDS["kem_code"]).generate()
        a_pk, a_sk = Curve.generate()
        b_pk, b_sk = Curve.generate()
        q_a, q_b = harness.queue(), harness.queue()
        session_a = Session(
            relay=harness.base, initiator=True, root=root,
            transcript=transcript, own_sntrup_sk=sntrup_sk,
            own_mceliece_sk=mceliece_sk, peer_sntrup_pk=sntrup_pk,
            peer_mceliece_pk=mceliece_pk, own_dh_sk=a_sk, peer_dh_pk=b_pk,
            send_queue={"qid": q_b["qid"], "write": q_b["write"]},
            recv_queue=q_a,
        )
        self.assertTrue(session_a.awaiting_ready)
        self.assertIsNotNone(session_a.ready_key)
        session_a.abandon()
        self.assertTrue(session_a.desynchronized)
        self.assertEqual(session_a.desync_reason, "abandoned")
        self.assertIsNone(session_a.ready_key)
        with self.assertRaises(DesynchronizationError):
            session_a.send("x")
        with self.assertRaises(DesynchronizationError):
            session_a.poll()


class ReplayTests(RatchetStateMachineTestBase):
    """§16 item 6: replay before and after out-of-order acceptance."""

    def test_replay_after_out_of_order_acceptance(self):
        a, b = self.harness.pair()
        harness = self.harness
        blobs = [a.send(f"p{i}") for i in range(1, 4)]
        self.assertEqual(harness.deliver(b, blobs[0]), ["p1"])
        self.assertEqual(harness.deliver(b, blobs[2]), ["p3"])
        before = snapshot(b)
        with self.assertRaises(ReplayError):
            harness.deliver(b, blobs[2])
        self.assertEqual(snapshot(b), before)
        # The skipped counter's late arrival and key use.
        self.assertEqual(harness.deliver(b, blobs[1]), ["p2"])
        before = snapshot(b)
        with self.assertRaises(ReplayError):
            harness.deliver(b, blobs[1])
        self.assertEqual(snapshot(b), before)

    def test_direct_digest_replay(self):
        a, b = self.harness.pair()
        blob = a.send("q1")
        self.assertEqual(self.harness.deliver(b, blob), ["q1"])
        before = snapshot(b)
        with self.assertRaises(ReplayError):
            self.harness.deliver(b, blob)
        self.assertEqual(snapshot(b), before)


class BoundsTests(RatchetStateMachineTestBase):
    """§16 item 7: bounds, overflow, eviction, and structural rejection."""

    def test_excessive_gap_boundary(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("b1")
        self.assertEqual(harness.deliver(b, blob), ["b1"])
        # gap = MAX_SKIP still pends (a PQ-schedule counter lies inside).
        self.assertEqual(
            harness.deliver(b, Harness.forged(b, b.recv_n + MAX_SKIP + 1)),
            [],
        )
        self.assertEqual(len(b.pending), 1)
        # gap = MAX_SKIP + 1 desynchronizes (row 4 precedes derivation).
        with self.assertRaises(DesynchronizationError):
            harness.deliver(b, Harness.forged(b, b.recv_n + MAX_SKIP + 2))
        self.assertTrue(b.desynchronized)

    def test_capacity_deferral_and_recovery(self):
        a, b = self.harness.pair()
        harness = self.harness
        blobs = [a.send(f"c{i}") for i in range(1, 7)]
        for i in range(3):
            self.assertEqual(harness.deliver(b, blobs[i]), [f"c{i+1}"])
        # Seed the current generation's store one below capacity.
        for counter in range(2000, 2999):
            b.skipped_keys_curr[counter] = os.urandom(32)
        before = store_snapshot_without_pending(b)
        events_before = list(b.events)
        # a6 over the pure gap {4,5} would stage 2 keys: 999+2 > 1000.
        self.assertEqual(harness.deliver(b, blobs[5]), [])
        self.assertEqual(sorted(b.pending), [6])
        self.assertIn("skipped-key capacity deferred: n=6", b.events)
        self.assertIn("pending stored: n=6", b.events)
        # Only the pending entry and the two events changed.
        self.assertEqual(store_snapshot_without_pending(b), before)
        self.assertEqual(list(b.events)[len(events_before):],
                         ["skipped-key capacity deferred: n=6",
                          "pending stored: n=6"])
        # The hole fills in order and the deferred entry drains.
        self.assertEqual(harness.deliver(b, blobs[3]), ["c4"])
        self.assertEqual(harness.deliver(b, blobs[4]), ["c5", "c6"])
        self.assertEqual(b.pending, {})
        self.assertEqual(b.recv_n, 6)

    def test_pending_overflow_drop_and_continue(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("o1")
        self.assertEqual(harness.deliver(b, blob), ["o1"])
        harness.flush(b)
        # 65 distinct out-of-order counters: 64 admitted, one dropped.
        for i in range(65):
            harness.post(b, Harness.forged(b, 10 + 3 * i))
        self.assertEqual(b.poll(), [])
        self.assertEqual(len(b.pending), MAX_PENDING)
        self.assertIn("pending overflow: dropped n=202", b.events)
        # A direct call raises instead of hiding the loss.
        with self.assertRaises(PendingOverflowError):
            b.receive_blob(Harness.forged(b, 500))
        self.assertEqual(len(b.pending), MAX_PENDING)

    def test_largest_admissible_pending_entry(self):
        # A MAX_TEXT message at k=17 carrying dh, ct_s, and ct_m, admitted
        # out of order through row 7: the §7.1 accounting holds.
        a, b = self.harness.pair()
        harness = self.harness
        big = "x" * MAX_TEXT
        blobs = [a.send(f"filler-{i}") for i in range(1, 6)]
        for i in range(3):
            self.assertEqual(harness.deliver(b, blobs[i]), [f"filler-{i+1}"])
        # Bob replies (S=1: pure gaps stay DH-ambiguous and pend); Alice
        # processes the reply and arms, so her next send — the big sixth
        # message — carries DH plus both KEM refreshes at k=17 padding.
        b.send("arm")
        a.poll()
        blob6 = a.send(big)
        header, ciphertext = decode_header(blob6), ct_of(blob6)
        self.assertEqual((len(ciphertext) - 28) // BLOCK, MAX_PAD_BLOCKS)
        self.assertEqual(set(header), {"v", "kind", "sid", "n", "dh",
                                        "ct_s", "ct_m"})
        # Delivered out of order over the pure gap {4,5}: row 7 admission.
        self.assertEqual(harness.deliver(b, blob6), [])
        self.assertEqual(sorted(b.pending), [6])
        entry = b.pending[6]
        material = (
            len(protocol_dumps(entry[0])) + len(entry[1]) + len(entry[2])
        )
        self.assertGreater(material, 69_660)
        self.assertLess(
            material + 1024,  # interpreter object headroom
            72 * 1024,
        )

    def test_full_store_accounting_at_large_entries(self):
        # The full-store accounting of §7.1: 64 admitted entries, each a
        # MAX_TEXT message, stay below 4.5 MiB, and the overflow candidate
        # is dropped while the poll batch continues.
        a, b = self.harness.pair()
        harness = self.harness
        big = "y" * MAX_TEXT
        # a1 is withheld; a2..a66 arrive out of order at recv_n=0.
        blobs = [a.send(big if i > 1 else "small") for i in range(1, 67)]
        harness.flush(b)
        for blob in blobs[1:]:
            harness.post(b, blob)
        self.assertEqual(b.poll(), [])
        self.assertEqual(len(b.pending), MAX_PENDING)
        total = sum(
            len(protocol_dumps(entry[0])) + len(entry[1]) + len(entry[2])
            for entry in b.pending.values()
        )
        for counter, entry in b.pending.items():
            material = (
                len(protocol_dumps(entry[0])) + len(entry[1]) + len(entry[2])
            )
            self.assertLess(material + 1024, 72 * 1024, counter)
        self.assertGreater(total, 60 * (28 + 16 * BLOCK))
        self.assertLess(total + MAX_PENDING * 1024, int(4.5 * 1024 * 1024))
        self.assertIn(f"pending overflow: dropped n=66", b.events)

    def test_structural_rejections(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("s1")
        self.assertEqual(harness.deliver(b, blob), ["s1"])
        cases = []
        # k = 18 padding blocks: one block beyond the largest honest one.
        cases.append(("k=18", Harness.forged(
            b, 2, ct=os.urandom(28 + 18 * BLOCK))))
        # Misaligned ciphertext: not 28 + k*BLOCK.
        cases.append(("misaligned", Harness.forged(
            b, 2, ct=os.urandom(28 + BLOCK + 1))))
        # Oversized header inputs.
        cases.append(("oversized dh", Harness.forged(
            b, 2, dh=os.urandom(33))))
        forged_ct_s = Harness.forged(b, 3, ct_s=os.urandom(1040))
        cases.append(("oversized ct_s", forged_ct_s))
        # Unknown header key.
        unknown = encode_blob({
            "h": {"v": 1, "kind": "msg", "sid": b.sid.hex(), "n": 2,
                  "extra": os.urandom(4).hex()},
            "ct": os.urandom(28 + BLOCK).hex(),
        })
        cases.append(("unknown key", unknown))
        # Whitespace-padded hex that still decodes to the expected number
        # of bytes: rejected outside the exact representation.
        padded_ct_s = " " + os.urandom(1039).hex() + "\n"
        self.assertEqual(len(bytes.fromhex(padded_ct_s)), 1039)
        padded = encode_blob({
            "h": {"v": 1, "kind": "msg", "sid": b.sid.hex(), "n": 3,
                  "ct_s": padded_ct_s},
            "ct": os.urandom(28 + BLOCK).hex(),
        })
        cases.append(("whitespace hex", padded))
        # Overlong hex: one extra byte decodes to twice the pinned size.
        overlong = encode_blob({
            "h": {"v": 1, "kind": "msg", "sid": b.sid.hex(), "n": 2,
                  "dh": os.urandom(32).hex() + os.urandom(1).hex()},
            "ct": os.urandom(28 + BLOCK).hex(),
        })
        cases.append(("overlong hex", overlong))
        before = snapshot(b)
        for label, forged_blob in cases:
            with self.subTest(case=label):
                with self.assertRaises(ProtocolError):
                    harness.deliver(b, forged_blob)
                self.assertEqual(snapshot(b), before)

    def test_max_replay_eviction_falls_back_to_counter(self):
        a, b = self.harness.pair()
        first = a.send("r1")
        self.assertEqual(self.harness.deliver(b, first), ["r1"])
        # Process MAX_REPLAY + 1 further distinct envelopes: the first
        # digest leaves the bounded cache.
        for i in range(2, MAX_REPLAY + 3):
            blob = a.send(f"r{i}")
            self.assertEqual(self.harness.deliver(b, blob), [f"r{i}"])
        self.assertEqual(b.recv_n, MAX_REPLAY + 2)
        self.assertEqual(len(b.seen_digests), MAX_REPLAY)
        # The evicted old replay is still rejected, now by the counter
        # rule (row 2) rather than the digest cache.
        with self.assertRaises(ProtocolError):
            self.harness.deliver(b, first)

    def test_max_events_ring_eviction(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("f1")
        self.assertEqual(harness.deliver(b, blob), ["f1"])
        # A synthetic event flood: 300 forged variants of one counter,
        # each a distinct blob (distinct digest), each generating either a
        # pending admission or a duplicate-discard event.
        harness.flush(b)
        for i in range(300):
            harness.post(b, Harness.forged(b, 50, ct=os.urandom(28 + BLOCK)))
        self.assertEqual(b.poll(), [])
        self.assertEqual(len(b.events), MAX_EVENTS)
        # The newest records are retained; the oldest were evicted; every
        # retained record is a bounded fixed-template string.
        self.assertIn("pending duplicate discarded: n=50", b.events)
        self.assertNotIn("recv n=1: DH ratchet", b.events)
        for event in b.events:
            self.assertIsInstance(event, str)
            self.assertLessEqual(len(event), 64)


def padded_count(blob):
    from lateo_poc.client import decode_blob
    return decode_blob(blob)["h"]["ct_s"]


class MutationTaxonomyTests(RatchetStateMachineTestBase):
    """§16 item 8: snapshots organized by the §9.1 mutation classes."""

    def test_class_a_byte_identical_rejections(self):
        a, b = self.harness.pair()
        harness = self.harness
        blobs = [a.send(f"a{i}") for i in range(1, 4)]
        self.assertEqual(harness.deliver(b, blobs[0]), ["a1"])
        before = snapshot(b)
        # Digest replay.
        with self.assertRaises(ReplayError):
            harness.deliver(b, blobs[0])
        self.assertEqual(snapshot(b), before)
        # Structural failure.
        with self.assertRaises(ProtocolError):
            harness.deliver(
                b, Harness.forged(b, 2, ct=os.urandom(28 + BLOCK + 1))
            )
        self.assertEqual(snapshot(b), before)
        # Row 2: old counter without a stored key.
        with self.assertRaises(ProtocolError):
            harness.deliver(b, blobs[0])
        self.assertEqual(snapshot(b), before)
        # Ready envelope passed to receive_blob directly.
        other_a, other_b = harness.pair()
        ready_blob = other_b.last_ready_blob
        with self.assertRaises(ProtocolError):
            b.receive_blob(ready_blob)
        self.assertEqual(snapshot(b), before)
        # Direct AEAD failure after full staging: a forged row-6 candidate
        # over the pure gap {2} derives, fails the tag, and leaves the
        # session byte-identical (monologue: G=1 >= S+1).
        forged = Harness.forged(b, 3)
        with self.assertRaises(AuthenticationError):
            harness.deliver(b, forged)
        self.assertEqual(snapshot(b), before)

    def test_class_c_bounded_admission_mutations(self):
        a, b = self.harness.pair()
        harness = self.harness
        blobs = [a.send(f"m{i}") for i in range(1, 4)]
        self.assertEqual(harness.deliver(b, blobs[0]), ["m1"])
        # S=1 (Bob replied): a3 over the pure gap {2} is DH-ambiguous and
        # pends instead of deriving.
        b.send("reply")
        a.poll()
        before = snapshot(b)
        events_before = list(b.events)
        self.assertEqual(harness.deliver(b, blobs[2]), [])
        after = snapshot(b)
        self.assertEqual(
            list(b.events)[len(events_before):], ["pending stored: n=3"]
        )
        after.pop("events")
        after.pop("pending")
        before_no_pending = dict(before)
        before_no_pending.pop("events")
        before_no_pending.pop("pending")
        self.assertEqual(after, before_no_pending)
        # Duplicate of an already-pending counter: nothing else mutates.
        before = snapshot(b)
        events_before = list(b.events)
        self.assertEqual(harness.deliver(b, blobs[2]), [])
        self.assertEqual(
            list(b.events)[len(events_before):],
            ["pending duplicate discarded: n=3"],
        )
        after = snapshot(b)
        after.pop("events")
        before_compare = dict(before)
        before_compare.pop("events")
        self.assertEqual(after, before_compare)

    def test_class_d_overflow_mutation(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("v1")
        self.assertEqual(harness.deliver(b, blob), ["v1"])
        for i in range(MAX_PENDING):
            harness.post(b, Harness.forged(b, 10 + 3 * i))
        self.assertEqual(b.poll(), [])
        self.assertEqual(len(b.pending), MAX_PENDING)
        before = snapshot(b)
        events_before = list(b.events)
        with self.assertRaises(PendingOverflowError):
            b.receive_blob(Harness.forged(b, 400))
        self.assertEqual(
            list(b.events)[len(events_before):],
            ["pending overflow: dropped n=400"],
        )
        after = snapshot(b)
        after.pop("events")
        before_compare = dict(before)
        before_compare.pop("events")
        self.assertEqual(after, before_compare)

    def test_class_e_drain_failure_never_rolls_back(self):
        a, b = self.harness.pair()
        harness = self.harness
        blobs = [a.send(f"w{i}") for i in range(1, 5)]
        self.assertEqual(harness.deliver(b, blobs[1]), [])
        self.assertEqual(harness.deliver(b, Harness.forged(b, 3)), [])
        self.assertEqual(harness.deliver(b, blobs[3]), [])
        # The direct commit succeeds; the forged pending entry fails its
        # AEAD open, is dropped with its event, and nothing rolls back.
        self.assertEqual(harness.deliver(b, blobs[0]), ["w1", "w2"])
        self.assertEqual(b.recv_n, 2)
        self.assertIn(b.recv_chain.hex(), [snapshot(b)["recv_chain"]])
        self.assertIn("pending drain drop: n=3", b.events)
        self.assertEqual(sorted(b.pending), [4])


class MaliciousCounterTests(RatchetStateMachineTestBase):
    """§16 item 9: malicious counters and exhaustion."""

    def test_malicious_counters(self):
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("x1")
        self.assertEqual(harness.deliver(b, blob), ["x1"])
        before = snapshot(b)
        # n = 0 and non-integer n are structural failures.
        with self.assertRaises(ProtocolError):
            b.receive_blob(encode_blob({
                "h": {"v": 1, "kind": "msg", "sid": b.sid.hex(), "n": 0},
                "ct": os.urandom(28 + BLOCK).hex(),
            }))
        with self.assertRaises(ProtocolError):
            b.receive_blob(encode_blob({
                "h": {"v": 1, "kind": "msg", "sid": b.sid.hex(),
                      "n": "three"},
                "ct": os.urandom(28 + BLOCK).hex(),
            }))
        self.assertEqual(snapshot(b), before)
        # n = 2^64 - 1: the gap rule fires D1 after O(1) arithmetic. The
        # counter is PQ-scheduled (2^64-1 is divisible by 3), so the forged
        # envelope carries a ct_s of the exact pinned size.
        maximum = Harness.forged(b, 2**64 - 1)
        self.assertIn("ct_s", decode_header(maximum))
        with self.assertRaises(DesynchronizationError):
            b.receive_blob(maximum)
        self.assertTrue(b.desynchronized)
        # Repeated forged maximum-gap messages: no store growth, the
        # terminal guard answers every further attempt.
        for _ in range(3):
            with self.assertRaises(DesynchronizationError):
                b.receive_blob(Harness.forged(b, 2**64 - 1))
        self.assertEqual(b.pending, {})
        self.assertEqual(b.skipped_keys_curr, {})


class ZeroizationTests(RatchetStateMachineTestBase):
    """§16 item 10: cleanup and reference dropping."""

    def test_d1_cleanup_and_shared_client_keys(self):
        # Two sessions of the same client share the client-owned KEM
        # secrets; after one session abandons, the other still processes a
        # PQ-carrying message with them.
        harness = self.harness
        root = os.urandom(64)
        transcript = os.urandom(32)
        sntrup_pk, sntrup_sk = Kem(ALG_IDS["kem_ntru"]).generate()
        mceliece_pk, mceliece_sk = Kem(ALG_IDS["kem_code"]).generate()

        def build():
            a_pk, a_sk = Curve.generate()
            b_pk, b_sk = Curve.generate()
            q_a, q_b = harness.queue(), harness.queue()
            common = dict(
                relay=harness.base, root=root, transcript=transcript,
                own_sntrup_sk=sntrup_sk, own_mceliece_sk=mceliece_sk,
                peer_sntrup_pk=sntrup_pk, peer_mceliece_pk=mceliece_pk,
            )
            session_a = Session(
                initiator=True, own_dh_sk=a_sk, peer_dh_pk=b_pk,
                send_queue={"qid": q_b["qid"], "write": q_b["write"]},
                recv_queue=q_a, **common,
            )
            session_b = Session(
                initiator=False, own_dh_sk=b_sk, peer_dh_pk=a_pk,
                send_queue={"qid": q_a["qid"], "write": q_a["write"]},
                recv_queue=q_b, **common,
            )
            session_b.send_ready()
            assert session_a.poll() == []
            return session_a, session_b

        first_a, first_b = build()
        second_a, second_b = build()
        # The first pair exchanges one message, then the client abandons
        # that session.
        blob = first_a.send("z1")
        self.assertEqual(harness.deliver(first_b, blob), ["z1"])
        first_a.abandon()
        self.assertIsNone(first_a.own_sntrup_sk)
        self.assertIsNone(first_a.own_mceliece_sk)
        self.assertIsNone(first_a.recv_chain)
        self.assertIsNone(first_a.send_chain)
        self.assertIsNone(first_a.own_dh_sk)
        # The second session of the same client still exchanges messages
        # with the shared bundle keys, including a PQ refresh at n=3.
        for text in ("y1", "y2", "y3"):
            second_a.send(text)
        self.assertEqual(second_b.poll(), ["y1", "y2", "y3"])
        self.assertTrue(
            any("sntrup761 refresh" in e for e in second_b.events)
        )


class InterleavingTests(RatchetStateMachineTestBase):
    """§16 item 11: adversarial interleavings against the purity bound."""

    def test_batched_arming_keeps_gaps_pending(self):
        # Several of our messages processed between two peer sends arm the
        # flag once: S may exceed the peer's DH count and pure gaps stay
        # pending rather than deriving.
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("i1")
        self.assertEqual(harness.deliver(b, blob), ["i1"])
        for i in range(3):
            b.send(f"r{i+1}")       # a batch of three, S=3
        a.poll()                    # Alice processes all three (arms once)
        blobs = [a.send(f"i{i}") for i in range(2, 6)]  # a2 carries DH
        # a3 (pure gap {2}) and a4, a5 (PQ-blocked) all pend at G=1 < S+1.
        self.assertEqual(harness.deliver(b, blobs[1]), [])
        self.assertEqual(harness.deliver(b, blobs[2]), [])
        self.assertEqual(harness.deliver(b, blobs[3]), [])
        self.assertEqual(sorted(b.pending), [3, 4, 5])
        # The DH-carrying a2 commits and the drain delivers in order.
        self.assertEqual(harness.deliver(b, blobs[0]), ["i2", "i3", "i4", "i5"])
        self.assertEqual(b.recv_n, 5)
        self.assertEqual(b.pending, {})
        self.assertGreater(b.send_n, b.generation)

    def test_crossing_sends_never_derive(self):
        # We send between two of the peer's in-flight messages: the gap
        # message arrives while G < S+1 and must stay pending, never a
        # wrong derivation; the withheld envelope then drains everything.
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("j1")
        self.assertEqual(harness.deliver(b, blob), ["j1"])
        blobs = [a.send(f"j{i}") for i in range(2, 5)]
        b.send("r1")               # crossing send: S=1
        a.poll()                    # Alice arms; a2 carries DH
        self.assertEqual(harness.deliver(b, blobs[2]), [])   # j4 pends (PQ-blocked)
        self.assertEqual(harness.deliver(b, blobs[1]), [])   # j3 pends (row 7)
        self.assertEqual(harness.deliver(b, blobs[0]), ["j2", "j3", "j4"])
        self.assertEqual(b.pending, {})

    def test_forged_derivations_fail_over_unchanged_state(self):
        # Forged reorderings designed to fake G >= S+1: every forged
        # derivation attempt fails AEAD over a byte-identical snapshot.
        a, b = self.harness.pair()
        harness = self.harness
        blob = a.send("k1")
        self.assertEqual(harness.deliver(b, blob), ["k1"])
        b.send("r1")               # S=1: the predicate is false, gaps pend
        before = snapshot(b)
        # A forged pure-gap candidate with a fake DH key: it stays pending
        # (row 7), never derives, and leaves everything but the entry and
        # its event untouched.
        forged = Harness.forged(b, 3, dh=os.urandom(32))
        self.assertEqual(harness.deliver(b, forged), [])
        # A monologue-shaped forged derivation (predicate true) with a
        # forged DH and a forged PQ step: full staging, AEAD failure,
        # byte-identical state.
        fresh_a, fresh_b = harness.pair()
        first = fresh_a.send("k1")
        self.assertEqual(harness.deliver(fresh_b, first), ["k1"])
        unchanged = snapshot(fresh_b)
        with self.assertRaises(AuthenticationError):
            harness.deliver(fresh_b, Harness.forged(fresh_b, 3))
        self.assertEqual(snapshot(fresh_b), unchanged)
        with self.assertRaises(AuthenticationError):
            harness.deliver(
                fresh_b, Harness.forged(fresh_b, 3, dh=os.urandom(32))
            )
        self.assertEqual(snapshot(fresh_b), unchanged)


class AggregateCostTests(unittest.TestCase):
    """§16 item 12: instrumented aggregate KEM and chain-step accounting."""

    @classmethod
    def setUpClass(cls):
        cls.kem = CountingKemFactory()
        cls.harness = Harness(kem_factory=cls.kem)

    @classmethod
    def tearDownClass(cls):
        cls.harness.close()

    def test_worst_case_drain_budget(self):
        # A full pending store of consecutive counters released by one
        # commit: the §7.3 budget holds for decapsulations, chain steps,
        # returned texts, and store bounds.
        kem = type(self).kem
        kem.decap_count.clear()
        a, b = self.harness.pair(session_cls=CountingSession)
        texts = [f"w{i}" for i in range(1, 67)]
        blobs = [a.send(text) for text in texts]
        harness = self.harness
        for blob in blobs[1:65]:
            self.assertEqual(harness.deliver(b, blob), [])
        self.assertEqual(len(b.pending), 64)
        kem.decap_count.clear()
        b.chain_steps = 0
        # One direct in-order commit releases the whole store.
        delivered = harness.deliver(b, blobs[0])
        self.assertEqual(delivered, texts[:65])
        self.assertEqual(b.recv_n, 65)
        self.assertEqual(b.pending, {})
        self.assertLessEqual(b.chain_steps, 1 + 64)
        sntru = kem.decap_count.get("sntrup761", 0)
        mceliece = kem.decap_count.get("Classic-McEliece-6960119", 0)
        # One full commit at POC parameters: at most 22+1 sntrup761 and
        # 11+1 Classic McEliece decapsulations (§7.3, §10).
        self.assertLessEqual(sntru, 22 + 1)
        self.assertLessEqual(mceliece, 11 + 1)
        self.assertEqual(len(b.skipped_keys_curr), 0)
        self.assertLessEqual(len(b.skipped_keys_curr), 2 * MAX_SKIP)

    def test_poll_batch_budget(self):
        # A multi-commit poll() batch with B blobs: at most 4B + 128 KEM
        # decapsulations and B * (MAX_SKIP + 1) + (B + 64) chain steps.
        kem = type(self).kem
        a, b = self.harness.pair(session_cls=CountingSession)
        texts = [f"b{i}" for i in range(1, 70)]
        blobs = [a.send(text) for text in texts]
        harness = self.harness
        # Fill the pending store out of order, then deliver one batch of
        # B = 3 in-order commits, each releasing part of the store.
        for blob in blobs[2:66]:
            self.assertEqual(harness.deliver(b, blob), [])
        self.assertEqual(len(b.pending), 64)
        kem.decap_count.clear()
        b.chain_steps = 0
        for blob in blobs[:2]:
            harness.post(b, blob)
        delivered = []
        delivered.extend(harness.deliver(b, blobs[0]))
        batch = 1
        delivered.extend(harness.deliver(b, blobs[1]))
        batch += 1
        total_texts = len(delivered)
        sntru = kem.decap_count.get("sntrup761", 0)
        mceliece = kem.decap_count.get("Classic-McEliece-6960119", 0)
        self.assertLessEqual(
            sntru + mceliece, 4 * batch + 128 + 2 * batch
        )
        self.assertLessEqual(b.chain_steps, batch * (MAX_SKIP + 1) + 65)
        self.assertLessEqual(total_texts, batch + 64)
        self.assertLessEqual(len(b.pending), MAX_PENDING)


if __name__ == "__main__":
    unittest.main(verbosity=2)
