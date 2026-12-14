"""Client minimale Lateo ROBUST: bundle, handshake, code e ratchet.

Il modulo implementa il ratchet lato ricezione come macchina a stati
limitata (docs/ratchet-state-machine.md): skipped key limitate per
generazione, archivio pending limitato, drain in due passate,
desincronizzazione esplicita. Il formato del filo e il percorso di invio
attivo restano invariati rispetto al POC ordinato; la demo e i consumatori
storici non cambiano comportamento in consegna ordinata.
"""
import base64
import collections
import hmac
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidTag

from .crypto_core import (
    ALG_IDS,
    BLOCK,
    PROFILE_ROBUST,
    Curve,
    EdSig,
    H256,
    Kem,
    SlhSig,
    aead_open,
    aead_seal,
    combine_root,
    composite_sign,
    composite_verify,
    hkdf,
    pad,
    unpad,
)
from .merkle import build_root, path_for, verify_path
from .serialization import (
    protocol_dumps,
    protocol_loads,
    relay_json_dumps,
    relay_json_loads,
)

EPOCH = 3       # POC: refresh sntrup761 ogni 3 messaggi per direzione
M = 2           # POC: refresh McEliece ogni 2 epoche (messaggio 6, 12, ...)
MAX_TEXT = 64 * 1024
MAX_SKIP = 1000    # canonical §8: skipped keys per chain generation
MAX_PENDING = 64   # pending envelopes above the receive head
MAX_REPLAY = 128   # bounded FIFO cache of processed blob digests
MAX_EVENTS = 256   # bounded diagnostic event log, newest retained
# Largest honest padding multiple: ceil((4 + 244 + MAX_TEXT) / BLOCK), where
# 4 is the pad() length prefix and 244 the fixed body CBOR overhead.
MAX_PAD_BLOCKS = 17


class ProtocolTestHooks:
    """Test-only protocol dependencies; production callers must leave them unset.

    Every dependency is required so a test cannot silently retain a randomized
    production operation while appearing to be fully deterministic.
    """

    def __init__(self, *, entropy, nonce, curve, ed_sig, kem, slh_sig):
        self.entropy = entropy
        self.nonce = nonce
        self.curve = curve
        self.ed_sig = ed_sig
        self.kem = kem
        self.slh_sig = slh_sig


class _ProductionHooks:
    entropy = staticmethod(os.urandom)
    nonce = staticmethod(os.urandom)
    curve = Curve
    ed_sig = EdSig
    kem = Kem
    slh_sig = SlhSig


_PRODUCTION_HOOKS = _ProductionHooks()


def _resolve_hooks(test_hooks):
    return _PRODUCTION_HOOKS if test_hooks is None else test_hooks


class LateoError(Exception):
    pass


class ProtocolError(LateoError):
    pass


class ProfileError(ProtocolError):
    pass


class FingerprintError(ProtocolError):
    pass


class AuthenticationError(ProtocolError):
    pass


class ReplayError(ProtocolError):
    pass


class DesynchronizationError(ProtocolError):
    """Terminal session state (D1 excessive gap or D3 abandonment)."""


class PendingOverflowError(ProtocolError):
    """The bounded pending store is full; the candidate was dropped."""


class RelayError(LateoError):
    pass


def rpc(relay: str, method: str, path: str, obj=None, token=None) -> dict:
    """Trasporto amministrativo HTTP: qui, e soltanto qui, si usa JSON."""
    data = None if obj is None else relay_json_dumps(obj)
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["X-Token"] = token
    req = Request(
        relay.rstrip("/") + path, data=data, headers=headers, method=method
    )
    try:
        with urlopen(req, timeout=15) as response:
            return relay_json_loads(response.read())
    except HTTPError as exc:
        try:
            detail = relay_json_loads(exc.read()).get("err", str(exc))
        except Exception:
            detail = str(exc)
        raise RelayError(f"relay HTTP {exc.code}: {detail}") from exc
    except (URLError, TimeoutError) as exc:
        raise RelayError(f"relay non raggiungibile: {exc}") from exc


def encode_blob(obj: dict) -> str:
    return base64.b64encode(protocol_dumps(obj)).decode("ascii")


def decode_blob(blob: str) -> dict:
    try:
        obj = protocol_loads(base64.b64decode(blob, validate=True))
    except Exception as exc:
        raise ProtocolError("blob non decodificabile") from exc
    if not isinstance(obj, dict):
        raise ProtocolError("blob non valido")
    return obj


def _create_queue(relay: str, *, entropy=os.urandom) -> dict:
    queue = {
        "qid": entropy(32).hex(),
        "write": entropy(32).hex(),
        "read": entropy(32).hex(),
    }
    rpc(
        relay,
        "PUT",
        "/q/" + queue["qid"],
        {"write": queue["write"], "read": queue["read"]},
    )
    return queue


def _public_queue(queue: dict) -> dict:
    return {"qid": queue["qid"], "write": queue["write"]}


def _bytes(hex_value, name: str, expected: int | None = None) -> bytes:
    try:
        value = bytes.fromhex(hex_value)
    except (TypeError, ValueError) as exc:
        raise ProtocolError(f"campo non esadecimale: {name}") from exc
    if expected is not None and len(value) != expected:
        raise ProtocolError(f"lunghezza non valida: {name}")
    return value


_MSG_HEADER_MANDATORY = frozenset({"v", "kind", "sid", "n"})
_MSG_HEADER_OPTIONAL = frozenset({"dh", "ct_s", "ct_m"})
_MSG_HEADER_KEYS = _MSG_HEADER_MANDATORY | _MSG_HEADER_OPTIONAL
# Exact encoded sizes admitted in a message header (design §5, issue #21).
_MSG_HEADER_HEX_BYTES = {"dh": 32, "ct_s": 1039, "ct_m": 194}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _strict_hex(value, name: str, expected_bytes: int) -> bytes:
    """Exact ASCII hexadecimal: exactly twice the expected byte length.

    Whitespace and every other character ignored or accepted by
    bytes.fromhex() is rejected outside that exact representation, so a
    structurally admitted header cannot encode more material than its
    pinned size (design §5, issue #21 mandatory clarification).
    """
    if (
        not isinstance(value, str)
        or len(value) != 2 * expected_bytes
        or not _HEX_DIGITS.issuperset(value)
    ):
        raise ProtocolError(f"codifica esadecimale non valida: {name}")
    return bytes.fromhex(value)


def _validate_static(static: dict) -> dict:
    try:
        payload = static["payload"]
        signature = static["signature"]
        if payload["v"] != 1:
            raise ProtocolError("versione bundle non supportata")
        if payload["profile"] != PROFILE_ROBUST:
            raise ProfileError("il bundle non usa il profilo ROBUST")
        if payload["alg"] != ALG_IDS:
            raise ProfileError("registry algoritmi incoerente o downgrade")
        identity = payload["identity"]
        spk = payload["spk"]
        ed_pk = _bytes(identity["ed"], "identity.ed", 32)
        slh_pk = _bytes(identity["slh"], "identity.slh", 48)
        _bytes(identity["dh"], "identity.dh", 32)
        _bytes(spk["dh"], "spk.dh", 32)
        _bytes(spk["sntrup"], "spk.sntrup", 1158)
        _bytes(payload["mceliece"], "mceliece", 1047319)
        _bytes(payload["opk_root"], "opk_root", 32)
        if not composite_verify(ed_pk, slh_pk, protocol_dumps(payload), signature):
            raise AuthenticationError("firma composita del bundle non valida")
        inbox = payload["inbox"]
        _bytes(inbox["qid"], "inbox.qid", 32)
        _bytes(inbox["write"], "inbox.write", 32)
        return payload
    except KeyError as exc:
        raise ProtocolError(f"campo bundle mancante: {exc}") from exc


def fetch_bundle(link: dict, consume_opk: bool = True) -> tuple[dict, dict | None]:
    """Scarica e autentica un bundle; la fingerprint è verificata per prima."""
    try:
        if link["v"] != 1:
            raise ProtocolError("versione link non supportata")
        if link["profile"] != PROFILE_ROBUST:
            raise ProfileError("il link non richiede il profilo ROBUST")
        relay = link["relay"].rstrip("/")
        channel = link["channel"]
        expected_fp = link["fp"]
        _bytes(channel, "link.channel", 32)
        _bytes(expected_fp, "link.fp", 32)
    except KeyError as exc:
        raise ProtocolError(f"campo link mancante: {exc}") from exc
    suffix = "" if consume_opk else "?opk=0"
    result = rpc(relay, "GET", "/b/" + channel + suffix)
    static = result.get("static")
    actual_fp = H256(protocol_dumps(static)).hex()
    if not hmac.compare_digest(actual_fp, expected_fp):
        raise FingerprintError("impronta del bundle non corrispondente")
    payload = _validate_static(static)
    opk = result.get("opk")
    if consume_opk:
        if opk is None:
            raise ProtocolError("nessuna one-time prekey disponibile")
        try:
            item = {"id": opk["id"], "dh": opk["dh"]}
            _bytes(opk["id"], "opk.id", 16)
            _bytes(opk["dh"], "opk.dh", 32)
            root = bytes.fromhex(payload["opk_root"])
            if not verify_path(protocol_dumps(item), opk["path"], root):
                raise AuthenticationError("percorso Merkle OPK non valido")
        except KeyError as exc:
            raise ProtocolError(f"campo OPK mancante: {exc}") from exc
    return static, opk


class Client:
    """Identità ROBUST generata localmente e pubblicata su un relay POC."""

    def __init__(
        self,
        name: str,
        relay: str,
        opk_count: int = 8,
        *,
        test_hooks: ProtocolTestHooks | None = None,
    ):
        if opk_count < 1:
            raise ValueError("serve almeno una OPK")
        self.name = name
        self.relay = relay.rstrip("/")
        self.sessions = {}
        self._test_hooks = test_hooks
        self._hooks = _resolve_hooks(test_hooks)

        self.ik_dh_pk, self.ik_dh_sk = self._hooks.curve.generate()
        self.spk_dh_pk, self.spk_dh_sk = self._hooks.curve.generate()
        self.ed_pk, self.ed_sk = self._hooks.ed_sig.generate()
        self.slh = self._hooks.slh_sig()
        self.slh_pk, self.slh_sk = self.slh.generate()
        self.sntrup = self._hooks.kem(ALG_IDS["kem_ntru"])
        self.sntrup_pk, self.sntrup_sk = self.sntrup.generate()
        self.mceliece = self._hooks.kem(ALG_IDS["kem_code"])
        self.mceliece_pk, self.mceliece_sk = self.mceliece.generate()
        self.inbox = _create_queue(self.relay, entropy=self._hooks.entropy)

        self.opk_secrets = {}
        leaves = []
        opks = []
        for _ in range(opk_count):
            opk_pk, opk_sk = self._hooks.curve.generate()
            opk_id = self._hooks.entropy(16).hex()
            self.opk_secrets[opk_id] = opk_sk
            item = {"id": opk_id, "dh": opk_pk.hex()}
            leaves.append(protocol_dumps(item))
            opks.append(item)
        root = build_root(leaves)
        for index, opk in enumerate(opks):
            opk["path"] = path_for(leaves, index)

        payload = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "alg": ALG_IDS,
            "identity": {
                "dh": self.ik_dh_pk.hex(),
                "ed": self.ed_pk.hex(),
                "slh": self.slh_pk.hex(),
            },
            "spk": {
                "dh": self.spk_dh_pk.hex(),
                "sntrup": self.sntrup_pk.hex(),
            },
            "mceliece": self.mceliece_pk.hex(),
            "opk_root": root.hex(),
            "inbox": _public_queue(self.inbox),
        }
        self.static = {
            "payload": payload,
            "signature": composite_sign(self.ed_sk, self.slh, protocol_dumps(payload)),
        }
        channel = self._hooks.entropy(32).hex()
        self.link = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "relay": self.relay,
            "channel": channel,
            "fp": H256(protocol_dumps(self.static)).hex(),
        }
        rpc(
            self.relay,
            "PUT",
            "/b/" + channel,
            {"static": self.static, "opks": opks},
        )

    def initiate(self, peer_link: dict, text: str = "") -> "Session":
        """Esegue X3DH-like + sntrup761 + McEliece e invia il primo blob."""
        if not isinstance(text, str) or len(text.encode()) > MAX_TEXT:
            raise ValueError("testo non valido o troppo grande")
        if peer_link.get("profile") != PROFILE_ROBUST:
            raise ProfileError("rifiutato: profilo del link incoerente")
        if peer_link.get("relay", "").rstrip("/") != self.relay:
            raise ProtocolError("il POC richiede lo stesso relay per i due client")
        static, opk = fetch_bundle(peer_link, consume_opk=True)
        payload = static["payload"]
        reply = _create_queue(self.relay, entropy=self._hooks.entropy)
        ek_pk, ek_sk = self._hooks.curve.generate()

        peer_ik = bytes.fromhex(payload["identity"]["dh"])
        peer_spk = bytes.fromhex(payload["spk"]["dh"])
        peer_opk = bytes.fromhex(opk["dh"])
        dh_parts = [
            Curve.dh(self.ik_dh_sk, peer_spk),
            Curve.dh(ek_sk, peer_ik),
            Curve.dh(ek_sk, peer_spk),
            Curve.dh(ek_sk, peer_opk),
        ]
        ct_s, ss_s = self._hooks.kem(ALG_IDS["kem_ntru"]).encap(
            bytes.fromhex(payload["spk"]["sntrup"])
        )
        ct_m, ss_m = self._hooks.kem(ALG_IDS["kem_code"]).encap(
            bytes.fromhex(payload["mceliece"])
        )
        root, transcript = combine_root(
            link=peer_link,
            bundle=static,
            ek_a_pub=ek_pk,
            ct_s=ct_s,
            ct_m=ct_m,
            dh_parts=dh_parts,
            ss_s=ss_s,
            ss_m=ss_m,
            alg_ids=payload["alg"],
        )
        header = {
            "v": 1,
            "kind": "init",
            "ika": self.ik_dh_pk.hex(),
            "eka": ek_pk.hex(),
            "ct_s": ct_s.hex(),
            "ct_m": ct_m.hex(),
            "opk": opk["id"],
        }
        body = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "alg": ALG_IDS,
            "fp": peer_link["fp"],
            "reply": _public_queue(reply),
            "alice_link": self.link,
            "text": text,
        }
        init_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/init-aead", length=32
        )
        ciphertext = aead_seal(
            init_key,
            protocol_dumps(header),
            pad(protocol_dumps(body)),
            nonce=self._hooks.nonce(12),
        )
        blob = encode_blob({"h": header, "ct": ciphertext.hex()})
        rpc(
            self.relay,
            "POST",
            "/q/" + payload["inbox"]["qid"],
            {"blob": blob},
            token=payload["inbox"]["write"],
        )
        session = Session(
            relay=self.relay,
            initiator=True,
            root=root,
            transcript=transcript,
            own_sntrup_sk=self.sntrup_sk,
            own_mceliece_sk=self.mceliece_sk,
            peer_sntrup_pk=bytes.fromhex(payload["spk"]["sntrup"]),
            peer_mceliece_pk=bytes.fromhex(payload["mceliece"]),
            own_dh_sk=ek_sk,
            peer_dh_pk=peer_spk,
            send_queue=_public_queue(payload["inbox"]),
            recv_queue=reply,
            test_hooks=self._test_hooks,
        )
        session.last_init_blob = blob
        self.sessions[session.sid.hex()] = session
        return session

    def accept_next(self) -> list[tuple["Session", str]]:
        """Preleva richieste iniziali dalla propria coda di contatto."""
        result = rpc(
            self.relay,
            "GET",
            "/q/" + self.inbox["qid"],
            token=self.inbox["read"],
        )
        accepted = []
        for blob in result["msgs"]:
            session, text = self._accept_init(blob)
            session.last_init_blob = blob
            self.sessions[session.sid.hex()] = session
            accepted.append((session, text))
        return accepted

    def _accept_init(self, blob: str) -> tuple["Session", str]:
        envelope = decode_blob(blob)
        try:
            header = envelope["h"]
            ciphertext = bytes.fromhex(envelope["ct"])
            if header["v"] != 1 or header["kind"] != "init":
                raise ProtocolError("atteso un messaggio init")
            opk_id = header["opk"]
            opk_sk = self.opk_secrets.get(opk_id)
            if opk_sk is None:
                raise ProtocolError("OPK sconosciuta o già consumata")
            ik_a = _bytes(header["ika"], "init.ika", 32)
            ek_a = _bytes(header["eka"], "init.eka", 32)
            ct_s = bytes.fromhex(header["ct_s"])
            ct_m = bytes.fromhex(header["ct_m"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("header init non valido") from exc

        dh_parts = [
            Curve.dh(self.spk_dh_sk, ik_a),
            Curve.dh(self.ik_dh_sk, ek_a),
            Curve.dh(self.spk_dh_sk, ek_a),
            Curve.dh(opk_sk, ek_a),
        ]
        ss_s = self._hooks.kem(ALG_IDS["kem_ntru"], self.sntrup_sk).decap(ct_s)
        ss_m = self._hooks.kem(ALG_IDS["kem_code"], self.mceliece_sk).decap(ct_m)
        root, transcript = combine_root(
            link=self.link,
            bundle=self.static,
            ek_a_pub=ek_a,
            ct_s=ct_s,
            ct_m=ct_m,
            dh_parts=dh_parts,
            ss_s=ss_s,
            ss_m=ss_m,
            alg_ids=self.static["payload"]["alg"],
        )
        init_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/init-aead", length=32
        )
        try:
            plaintext = aead_open(init_key, protocol_dumps(header), ciphertext)
        except InvalidTag as exc:
            raise AuthenticationError("autenticazione init fallita") from exc
        try:
            body = protocol_loads(unpad(plaintext))
            if body["v"] != 1:
                raise ProtocolError("versione init non supportata")
            if body["profile"] != PROFILE_ROBUST or body["alg"] != ALG_IDS:
                raise ProfileError("rifiutato: downgrade o profilo incoerente")
            if body["fp"] != self.link["fp"]:
                raise FingerprintError("impronta nel body init incoerente")
            if not isinstance(body["text"], str):
                raise ProtocolError("testo init non valido")
            alice_link = body["alice_link"]
            reply = body["reply"]
            _bytes(reply["qid"], "reply.qid", 32)
            _bytes(reply["write"], "reply.write", 32)
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("body init non valido") from exc

        alice_static, _ = fetch_bundle(alice_link, consume_opk=False)
        alice_payload = alice_static["payload"]
        session_inbox = _create_queue(self.relay, entropy=self._hooks.entropy)
        session = Session(
            relay=self.relay,
            initiator=False,
            root=root,
            transcript=transcript,
            own_sntrup_sk=self.sntrup_sk,
            own_mceliece_sk=self.mceliece_sk,
            peer_sntrup_pk=bytes.fromhex(alice_payload["spk"]["sntrup"]),
            peer_mceliece_pk=bytes.fromhex(alice_payload["mceliece"]),
            own_dh_sk=self.spk_dh_sk,
            peer_dh_pk=ek_a,
            send_queue=reply,
            recv_queue=session_inbox,
            test_hooks=self._test_hooks,
        )
        session.send_ready()
        del self.opk_secrets[opk_id]
        return session, body["text"]


class Session:
    """Ratchet POC limitato: skipped key, pending, drain e desync.

    Implements the approved receive-side state machine
    (docs/ratchet-state-machine.md) on an unchanged wire format and an
    unchanged active send path: send() gains only its terminal-state entry
    guard, and every in-order positive expectation round-trips
    byte-identically.
    """

    def __init__(
        self,
        *,
        relay: str,
        initiator: bool,
        root: bytes,
        transcript: bytes,
        own_sntrup_sk: bytes,
        own_mceliece_sk: bytes,
        peer_sntrup_pk: bytes,
        peer_mceliece_pk: bytes,
        own_dh_sk: bytes,
        peer_dh_pk: bytes,
        send_queue: dict,
        recv_queue: dict,
        test_hooks: ProtocolTestHooks | None = None,
    ):
        self.relay = relay
        self._test_hooks = test_hooks
        self._hooks = _resolve_hooks(test_hooks)
        self.initiator = initiator
        self.transcript = transcript
        self.sid = H256(b"lateo/v1/session-id" + root)[:16]
        self.ready_key = hkdf(
            root, salt=transcript, info=b"lateo/v1/ready-aead", length=32
        )
        self.awaiting_ready = initiator
        chains = hkdf(
            root, salt=transcript, info=b"lateo/v1/chains", length=64
        )
        if initiator:
            self.send_chain, self.recv_chain = chains[:32], chains[32:]
        else:
            self.recv_chain, self.send_chain = chains[:32], chains[32:]
        self.own_sntrup_sk = own_sntrup_sk
        self.own_mceliece_sk = own_mceliece_sk
        self.peer_sntrup_pk = peer_sntrup_pk
        self.peer_mceliece_pk = peer_mceliece_pk
        self.own_dh_sk = own_dh_sk
        self.peer_dh_pk = peer_dh_pk
        self.send_queue = send_queue
        self.recv_queue = recv_queue
        self.send_n = 0
        self.recv_n = 0
        self.need_dh_send = True
        self.expect_dh_recv = True
        # Bounded receive-side state (design §4.2).
        self.seen_digests = collections.deque(maxlen=MAX_REPLAY)
        self.events = collections.deque(maxlen=MAX_EVENTS)
        self.skipped_keys_prev: dict[int, bytes] = {}
        self.skipped_keys_curr: dict[int, bytes] = {}
        self.generation = 0
        self.pending: dict[int, tuple[dict, bytes, bytes]] = {}
        self.desynchronized = False
        self.desync_reason = None
        self.last_blob = None

    def _mix_dh(self, chain: bytes, secret: bytes, public: bytes) -> bytes:
        return hkdf(
            chain + secret,
            salt=self.transcript,
            info=b"lateo/v1/dh-ratchet" + public,
            length=32,
        )

    def _mix_pq(
        self,
        chain: bytes,
        n: int,
        ct_s: bytes,
        ct_m: bytes,
        ss_s: bytes,
        ss_m: bytes,
    ) -> bytes:
        return hkdf(
            chain + ss_s + ss_m,
            salt=self.transcript,
            info=(
                b"lateo/v1/pq-ratchet"
                + n.to_bytes(8, "big")
                + ct_s
                + ct_m
            ),
            length=32,
        )

    @staticmethod
    def _message_keys(chain: bytes) -> tuple[bytes, bytes]:
        message_key = H256(b"lateo/v1/message-key" + chain)
        next_chain = H256(b"lateo/v1/chain-key" + chain)
        return message_key, next_chain

    def send_ready(self) -> str:
        """Bob comunica ad Alice la coda pairwise dedicata Alice → Bob."""
        if self.initiator or self.ready_key is None:
            raise ProtocolError("conferma ready non consentita in questo stato")
        header = {"v": 1, "kind": "ready", "sid": self.sid.hex()}
        body = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "alg": ALG_IDS,
            "queue": _public_queue(self.recv_queue),
        }
        ciphertext = aead_seal(
            self.ready_key,
            protocol_dumps(header),
            pad(protocol_dumps(body)),
            nonce=self._hooks.nonce(12),
        )
        blob = encode_blob({"h": header, "ct": ciphertext.hex()})
        rpc(
            self.relay,
            "POST",
            "/q/" + self.send_queue["qid"],
            {"blob": blob},
            token=self.send_queue["write"],
        )
        self.ready_key = None
        self.last_ready_blob = blob
        self.events.append("ready: coda pairwise Alice → Bob creata")
        return blob

    def _receive_ready(self, blob: str) -> None:
        digest = H256(blob.encode("ascii"))
        if digest in self.seen_digests:
            raise ReplayError("rifiutato: conferma ready già elaborata")
        if not self.awaiting_ready or self.ready_key is None:
            raise ProtocolError("conferma ready inattesa")
        envelope = decode_blob(blob)
        try:
            header = envelope["h"]
            ciphertext = bytes.fromhex(envelope["ct"])
            if (
                header["v"] != 1
                or header["kind"] != "ready"
                or header["sid"] != self.sid.hex()
            ):
                raise ProtocolError("header ready non valido")
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("header ready non valido") from exc
        try:
            plaintext = aead_open(self.ready_key, protocol_dumps(header), ciphertext)
        except InvalidTag as exc:
            raise AuthenticationError("autenticazione ready fallita") from exc
        try:
            body = protocol_loads(unpad(plaintext))
            if body["v"] != 1:
                raise ProtocolError("versione ready non supportata")
            if body["profile"] != PROFILE_ROBUST or body["alg"] != ALG_IDS:
                raise ProfileError("rifiutato: downgrade nel ready")
            queue = body["queue"]
            _bytes(queue["qid"], "ready.qid", 32)
            _bytes(queue["write"], "ready.write", 32)
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("body ready non valido") from exc
        self.send_queue = {"qid": queue["qid"], "write": queue["write"]}
        self.awaiting_ready = False
        self.ready_key = None
        self.seen_digests.append(digest)
        self.events.append("ready: coda pairwise Alice → Bob attiva")

    def send(self, text: str) -> str:
        # Terminal-state entry guard: the only send() change approved by the
        # orchestrator review of PR #19 (design §4.2, §11). On an active
        # session everything below this guard is unchanged.
        if self.desynchronized:
            raise DesynchronizationError(
                "rifiutato: sessione desincronizzata"
            )
        if self.awaiting_ready:
            raise ProtocolError("attendi la conferma ready prima di inviare")
        if not isinstance(text, str) or len(text.encode()) > MAX_TEXT:
            raise ValueError("testo non valido o troppo grande")
        n = self.send_n + 1
        chain = self.send_chain
        new_dh_sk = None
        new_dh_pk = None
        dh_secret = None
        if self.need_dh_send:
            new_dh_pk, new_dh_sk = self._hooks.curve.generate()
            dh_secret = Curve.dh(new_dh_sk, self.peer_dh_pk)
            chain = self._mix_dh(chain, dh_secret, new_dh_pk)

        ct_s = ct_m = b""
        ss_s = ss_m = b""
        if n % EPOCH == 0:
            ct_s, ss_s = self._hooks.kem(ALG_IDS["kem_ntru"]).encap(
                self.peer_sntrup_pk
            )
            if n % (EPOCH * M) == 0:
                ct_m, ss_m = self._hooks.kem(ALG_IDS["kem_code"]).encap(
                    self.peer_mceliece_pk
                )
            chain = self._mix_pq(chain, n, ct_s, ct_m, ss_s, ss_m)

        header = {
            "v": 1,
            "kind": "msg",
            "sid": self.sid.hex(),
            "n": n,
        }
        if new_dh_pk is not None:
            header["dh"] = new_dh_pk.hex()
        if ct_s:
            header["ct_s"] = ct_s.hex()
        if ct_m:
            header["ct_m"] = ct_m.hex()
        body = {
            "v": 1,
            "profile": PROFILE_ROBUST,
            "alg": ALG_IDS,
            "text": text,
        }
        message_key, next_chain = self._message_keys(chain)
        ciphertext = aead_seal(
            message_key,
            protocol_dumps(header),
            pad(protocol_dumps(body)),
            nonce=self._hooks.nonce(12),
        )
        blob = encode_blob({"h": header, "ct": ciphertext.hex()})
        rpc(
            self.relay,
            "POST",
            "/q/" + self.send_queue["qid"],
            {"blob": blob},
            token=self.send_queue["write"],
        )

        self.send_chain = next_chain
        self.send_n = n
        if new_dh_sk is not None:
            self.own_dh_sk = new_dh_sk
            self.events.append(f"send n={n}: DH ratchet")
        if ct_s:
            self.events.append(f"send n={n}: sntrup761 refresh")
        if ct_m:
            self.events.append(f"send n={n}: McEliece refresh")
        self.need_dh_send = False
        self.expect_dh_recv = True
        self.last_blob = blob
        return blob

    # ------------------------------------------------------------------
    # Receive-side state machine (design §5-§13)

    def _record_event(self, event: str) -> None:
        """Fixed-template event into the bounded ring; a full log evicts."""
        self.events.append(event)

    def _validate_message_envelope(self, blob: str) -> tuple[dict, bytes]:
        """Structural validation, design §5 step 2 (issue #21 clarification).

        Runs before counter classification and pending admission; failures
        raise ProtocolError or ProfileError with no state change. The
        authenticated header bytes remain the AEAD associated data.
        """
        envelope = decode_blob(blob)
        try:
            header = envelope["h"]
            ciphertext = bytes.fromhex(envelope["ct"])
            if not isinstance(header, dict):
                raise ProtocolError("header messaggio non valido")
            if header.get("v") != 1 or header.get("kind") != "msg":
                raise ProtocolError("atteso un messaggio ordinario")
            if header.get("sid") != self.sid.hex():
                raise ProtocolError("sessione non corrispondente")
            keys = set(header)
            if keys - _MSG_HEADER_KEYS or _MSG_HEADER_MANDATORY - keys:
                raise ProtocolError("chiavi header messaggio non ammesse")
            n = header["n"]
            if not isinstance(n, int) or not 1 <= n <= 2**64 - 1:
                raise ProtocolError("contatore messaggio non valido")
            expect_s = n % EPOCH == 0
            expect_m = n % (EPOCH * M) == 0
            if ("ct_s" in header) != expect_s:
                raise ProfileError("refresh sntrup761 mancante o inatteso")
            if ("ct_m" in header) != expect_m:
                raise ProfileError("refresh McEliece mancante o inatteso")
            for field, size in _MSG_HEADER_HEX_BYTES.items():
                if field in header:
                    _strict_hex(header[field], f"msg.{field}", size)
            if (
                len(ciphertext) < 28 + BLOCK
                or (len(ciphertext) - 28) % BLOCK
                or (len(ciphertext) - 28) // BLOCK > MAX_PAD_BLOCKS
            ):
                raise ProtocolError("lunghezza ciphertext non ammissibile")
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("header messaggio non valido") from exc
        return header, ciphertext

    def _admit_pending(
        self, n: int, header: dict, ciphertext: bytes, digest: bytes
    ) -> None:
        """Pending admission, design §7.1: dedup, bounded first-come store."""
        if n in self.pending:
            self._record_event(f"pending duplicate discarded: n={n}")
            return
        if len(self.pending) >= MAX_PENDING:
            self._record_event(f"pending overflow: dropped n={n}")
            raise PendingOverflowError(
                "rifiutato: archivio pending pieno, candidato scartato"
            )
        self.pending[n] = (header, ciphertext, digest)
        self._record_event(f"pending stored: n={n}")

    def _derive_step(self, chain: bytes, n: int, header: dict):
        """Reproduce message n's chain step from its own header (§2)."""
        try:
            new_peer_dh = (
                _strict_hex(header["dh"], "msg.dh", 32)
                if "dh" in header
                else None
            )
            ct_s = bytes.fromhex(header.get("ct_s", ""))
            ct_m = bytes.fromhex(header.get("ct_m", ""))
            if new_peer_dh is not None:
                dh_secret = Curve.dh(self.own_dh_sk, new_peer_dh)
                chain = self._mix_dh(chain, dh_secret, new_peer_dh)
            ss_s = ss_m = b""
            if ct_s:
                ss_s = self._hooks.kem(
                    ALG_IDS["kem_ntru"], self.own_sntrup_sk
                ).decap(ct_s)
                if ct_m:
                    ss_m = self._hooks.kem(
                        ALG_IDS["kem_code"], self.own_mceliece_sk
                    ).decap(ct_m)
                chain = self._mix_pq(chain, n, ct_s, ct_m, ss_s, ss_m)
        except ValueError as exc:
            raise ProtocolError("passo di catena non derivabile") from exc
        message_key, next_chain = self._message_keys(chain)
        return new_peer_dh, ct_s, ct_m, message_key, next_chain

    def _open_and_validate_body(
        self, message_key: bytes, header: dict, ciphertext: bytes
    ) -> str:
        """AEAD-open over the authenticated header and validate the body."""
        try:
            plaintext = aead_open(
                message_key, protocol_dumps(header), ciphertext
            )
        except InvalidTag as exc:
            raise AuthenticationError(
                "autenticazione messaggio fallita"
            ) from exc
        try:
            body = protocol_loads(unpad(plaintext))
            if body["v"] != 1:
                raise ProtocolError("versione messaggio non supportata")
            if body["profile"] != PROFILE_ROBUST or body["alg"] != ALG_IDS:
                raise ProfileError("rifiutato: downgrade o profilo incoerente")
            if not isinstance(body["text"], str):
                raise ProtocolError("testo messaggio non valido")
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("body messaggio non valido") from exc
        return body["text"]

    def _commit_receive(
        self,
        n: int,
        new_peer_dh: bytes | None,
        ct_s: bytes,
        ct_m: bytes,
        next_chain: bytes,
        digest: bytes,
        staged: list[tuple[int, bytes]] | None = None,
    ) -> None:
        """Apply an authenticated commit: chains, counters, generation (§9)."""
        self.recv_chain = next_chain
        self.recv_n = n
        for counter, key in staged or ():
            self.skipped_keys_curr[counter] = key
            self._record_event(f"skipped key stored: n={counter}")
        if new_peer_dh is not None:
            self.peer_dh_pk = new_peer_dh
            self.generation += 1
            self.skipped_keys_prev, self.skipped_keys_curr = (
                self.skipped_keys_curr,
                {},
            )
            self._record_event(f"recv n={n}: DH ratchet")
        if ct_s:
            self._record_event(f"recv n={n}: sntrup761 refresh")
        if ct_m:
            self._record_event(f"recv n={n}: McEliece refresh")
        self.need_dh_send = True
        self.expect_dh_recv = False
        self.seen_digests.append(digest)

    def _deliver_with_skipped_key(
        self, counter: int, store: dict[int, bytes], header: dict,
        ciphertext: bytes, digest: bytes,
    ) -> str:
        """Row 1 semantics: decrypt with the single-use stored key (§6)."""
        message_key = store[counter]
        text = self._open_and_validate_body(message_key, header, ciphertext)
        del store[counter]
        self._record_event(f"skipped key used: n={counter}")
        self.need_dh_send = True
        self.expect_dh_recv = False
        self.seen_digests.append(digest)
        return text

    def _process_in_order(
        self, n: int, header: dict, ciphertext: bytes, digest: bytes
    ) -> list[str]:
        """Row 3: derive from the current chain; the AEAD tag adjudicates."""
        new_peer_dh, ct_s, ct_m, message_key, next_chain = self._derive_step(
            self.recv_chain, n, header
        )
        text = self._open_and_validate_body(message_key, header, ciphertext)
        self._commit_receive(n, new_peer_dh, ct_s, ct_m, next_chain, digest)
        return [text] + self._drain()

    def _process_pure_gap(
        self, n: int, header: dict, ciphertext: bytes, digest: bytes
    ) -> list[str]:
        """Row 6: stage skipped keys for the pure gap, derive n, commit."""
        chain = self.recv_chain
        staged: list[tuple[int, bytes]] = []
        for counter in range(self.recv_n + 1, n):
            message_key, chain = self._message_keys(chain)
            staged.append((counter, message_key))
        new_peer_dh, ct_s, ct_m, message_key, next_chain = self._derive_step(
            chain, n, header
        )
        text = self._open_and_validate_body(message_key, header, ciphertext)
        self._commit_receive(
            n, new_peer_dh, ct_s, ct_m, next_chain, digest, staged
        )
        return [text] + self._drain()

    def _drain(self) -> list[str]:
        """Two-pass drain, design §7.2; never raises, never rolls back."""
        texts: list[str] = []
        # Pass 1 — in-order drain: contiguous pending entries, row 3 rules.
        while True:
            n = self.recv_n + 1
            entry = self.pending.pop(n, None)
            if entry is None:
                break
            header, ciphertext, digest = entry
            try:
                new_peer_dh, ct_s, ct_m, message_key, next_chain = (
                    self._derive_step(self.recv_chain, n, header)
                )
                text = self._open_and_validate_body(
                    message_key, header, ciphertext
                )
            except (
                LateoError, ValueError, TypeError, AssertionError
            ):
                self._record_event(f"pending drain drop: n={n}")
                break
            self._commit_receive(
                n, new_peer_dh, ct_s, ct_m, next_chain, digest
            )
            self._record_event(f"pending drained: n={n}")
            texts.append(text)
        # Pass 2 — sweep: entries at or below the head are reconciled with
        # live skipped keys or dropped as expired.
        for counter in sorted(self.pending):
            if counter > self.recv_n:
                break
            header, ciphertext, digest = self.pending.pop(counter)
            store = (
                self.skipped_keys_curr
                if counter in self.skipped_keys_curr
                else self.skipped_keys_prev
            )
            if counter not in store:
                self._record_event(f"pending drain drop: n={counter}")
                continue
            try:
                text = self._deliver_with_skipped_key(
                    counter, store, header, ciphertext, digest
                )
            except (LateoError, ValueError, TypeError, AssertionError):
                # AEAD failure drops the entry and keeps the key, as in row 1.
                self._record_event(f"pending drain drop: n={counter}")
                continue
            self._record_event(f"pending drained: n={counter}")
            texts.append(text)
        return texts

    def _desynchronize(self, reason: str) -> None:
        """Enter DESYNCHRONIZED: §13 cleanup, terminal fields, event."""
        self.desynchronized = True
        self.desync_reason = reason
        self.recv_chain = None
        self.send_chain = None
        self.own_dh_sk = None
        self.peer_dh_pk = None
        self.ready_key = None
        # Client-owned bundle secrets: drop the session's references only.
        self.own_sntrup_sk = None
        self.own_mceliece_sk = None
        self.peer_sntrup_pk = None
        self.peer_mceliece_pk = None
        self.skipped_keys_prev = {}
        self.skipped_keys_curr = {}
        self.pending = {}
        self._record_event(f"desynchronized: {reason}")

    def abandon(self) -> None:
        """D3: public, idempotent application abandonment; no relay I/O.

        Callable in any non-terminal state (ACTIVE, or AWAITING_READY before
        the ready confirmation, where the cleanup also clears ready_key).
        On an already-terminal session it is a silent no-op.
        """
        if self.desynchronized:
            return
        self._desynchronize("abandoned")

    def receive_blob(self, blob: str) -> list[str]:
        """Consume one envelope; returns its texts in delivery order (§12)."""
        if self.desynchronized:
            raise DesynchronizationError("rifiutato: sessione desincronizzata")
        digest = H256(blob.encode("ascii"))
        if digest in self.seen_digests:
            raise ReplayError("rifiutato: blob già elaborato")
        header, ciphertext = self._validate_message_envelope(blob)
        n = header["n"]
        if n <= self.recv_n:
            # Rows 1-2: old counters.
            for store in (self.skipped_keys_curr, self.skipped_keys_prev):
                if n in store:
                    text = self._deliver_with_skipped_key(
                        n, store, header, ciphertext, digest
                    )
                    return [text] + self._drain()
            raise ProtocolError("messaggio scaduto o già elaborato")
        if n == self.recv_n + 1:
            # Row 3: in-order, always attempted.
            return self._process_in_order(n, header, ciphertext, digest)
        # Rows 4-8: out of order. Row 4 is evaluated first (§5.1), so an
        # attacker-controlled counter never drives more than MAX_SKIP
        # iterations and pending storage never receives a message the
        # canonical rule has already declared desynchronizing.
        gap = n - self.recv_n - 1
        if gap > MAX_SKIP:
            self._desynchronize("excessive gap")
            raise DesynchronizationError(
                "rifiutato: salto eccessivo, sessione desincronizzata"
            )
        # PQ-schedule counters inside the gap block direct derivation.
        first_pq = (self.recv_n // EPOCH + 1) * EPOCH
        pure_gap = first_pq >= n
        predicate = self.generation >= self.send_n + 1
        if pure_gap and predicate:
            if len(self.skipped_keys_curr) + gap > MAX_SKIP:
                # Row 8: capacity deferral — staging is discarded, the
                # candidate is never silently lost (§6).
                self._record_event(f"skipped-key capacity deferred: n={n}")
                self._admit_pending(n, header, ciphertext, digest)
                return []
            # Row 6: provably derivable, AEAD adjudicates.
            return self._process_pure_gap(n, header, ciphertext, digest)
        # Rows 5 and 7: PQ-blocked or DH-ambiguous; never derives.
        self._admit_pending(n, header, ciphertext, digest)
        return []

    def poll(self) -> list[str]:
        # Terminal guard before relay consumption: a terminal session
        # fetches no blobs, so a call that cannot deliver anything never
        # destroys relay state (§11).
        if self.desynchronized:
            raise DesynchronizationError("rifiutato: sessione desincronizzata")
        result = rpc(
            self.relay,
            "GET",
            "/q/" + self.recv_queue["qid"],
            token=self.recv_queue["read"],
        )
        texts = []
        for blob in result["msgs"]:
            envelope = decode_blob(blob)
            kind = envelope.get("h", {}).get("kind")
            if kind == "ready":
                self._receive_ready(blob)
            else:
                try:
                    texts.extend(self.receive_blob(blob))
                except PendingOverflowError:
                    # The single poll() isolation (§7.1, §12): the overflow
                    # event is recorded and the batch continues, because
                    # aborting would multiply a one-message loss.
                    continue
        return texts
