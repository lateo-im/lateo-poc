"""Client minimale Lateo ROBUST: bundle, handshake, code e ratchet.

Il modulo implementa volutamente un sottoinsieme ordinato del protocollo. Non
supporta messaggi fuori ordine, skipped keys, persistenza o multi-dispositivo.
"""
import base64
import hmac
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidTag

from .crypto_core import (
    ALG_IDS,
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
    """Ratchet ordinato POC: DH al cambio direzione, KDF e refresh PQ periodici."""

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
        self.seen_blobs = set()
        self.events = []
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
        if digest in self.seen_blobs:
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
        self.seen_blobs.add(digest)
        self.events.append("ready: coda pairwise Alice → Bob attiva")

    def send(self, text: str) -> str:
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

    def receive_blob(self, blob: str) -> str:
        digest = H256(blob.encode("ascii"))
        if digest in self.seen_blobs:
            raise ReplayError("rifiutato: blob già elaborato")
        envelope = decode_blob(blob)
        try:
            header = envelope["h"]
            ciphertext = bytes.fromhex(envelope["ct"])
            if header["v"] != 1 or header["kind"] != "msg":
                raise ProtocolError("atteso un messaggio ordinario")
            if header["sid"] != self.sid.hex():
                raise ProtocolError("sessione non corrispondente")
            n = header["n"]
            if not isinstance(n, int) or n != self.recv_n + 1:
                raise ProtocolError("fuori ordine o salto non supportato dal POC")
            has_dh = "dh" in header
            if has_dh != self.expect_dh_recv:
                raise ProtocolError("transizione DH ratchet incoerente")
            expect_s = n % EPOCH == 0
            expect_m = n % (EPOCH * M) == 0
            if ("ct_s" in header) != expect_s:
                raise ProfileError("refresh sntrup761 mancante o inatteso")
            if ("ct_m" in header) != expect_m:
                raise ProfileError("refresh McEliece mancante o inatteso")
            new_peer_dh = (
                _bytes(header["dh"], "msg.dh", 32) if has_dh else None
            )
            ct_s = bytes.fromhex(header.get("ct_s", ""))
            ct_m = bytes.fromhex(header.get("ct_m", ""))
        except (KeyError, TypeError, ValueError) as exc:
            raise ProtocolError("header messaggio non valido") from exc

        chain = self.recv_chain
        if new_peer_dh is not None:
            dh_secret = Curve.dh(self.own_dh_sk, new_peer_dh)
            chain = self._mix_dh(chain, dh_secret, new_peer_dh)
        ss_s = ss_m = b""
        if ct_s:
            ss_s = self._hooks.kem(ALG_IDS["kem_ntru"], self.own_sntrup_sk).decap(
                ct_s
            )
            if ct_m:
                ss_m = self._hooks.kem(
                    ALG_IDS["kem_code"], self.own_mceliece_sk
                ).decap(ct_m)
            chain = self._mix_pq(chain, n, ct_s, ct_m, ss_s, ss_m)
        message_key, next_chain = self._message_keys(chain)
        try:
            plaintext = aead_open(message_key, protocol_dumps(header), ciphertext)
        except InvalidTag as exc:
            raise AuthenticationError("autenticazione messaggio fallita") from exc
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

        self.recv_chain = next_chain
        self.recv_n = n
        if new_peer_dh is not None:
            self.peer_dh_pk = new_peer_dh
            self.events.append(f"recv n={n}: DH ratchet")
        if ct_s:
            self.events.append(f"recv n={n}: sntrup761 refresh")
        if ct_m:
            self.events.append(f"recv n={n}: McEliece refresh")
        self.need_dh_send = True
        self.expect_dh_recv = False
        self.seen_blobs.add(digest)
        return body["text"]

    def poll(self) -> list[str]:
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
                texts.append(self.receive_blob(blob))
        return texts
