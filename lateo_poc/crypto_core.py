"""Lateo POC — primitive crittografiche del profilo ROBUST.

Dipendenze: cryptography (X25519, Ed25519, ChaCha20-Poly1305, HKDF),
liboqs-python (sntrup761 e SLH-DSA) e libmceliece (Classic-McEliece-6960119).

Deviazione POC dalla bozza: SHA-512 troncato a 256 bit per H256. Le strutture
del protocollo sono serializzate in CBOR deterministico RFC 8949. Non usare
questo modulo in produzione.
"""
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import oqs

from .mceliece import ALG_ID as MCELIECE_ALG_ID
from .mceliece import LibMcEliece6960119
from .serialization import protocol_dumps

BLOCK = 4096
PROFILE_ROBUST = 0x01
ALG_IDS = {
    "aead": "ChaCha20-Poly1305",
    "curve": "X25519",
    "hash": "SHA-512/256",
    "kdf": "HKDF-SHA-512",
    "kem_code": "Classic-McEliece-6960119",
    "kem_ntru": "sntrup761",
    "sig_composite": "Ed25519+SLH_DSA_PURE_SHA2_192S",
    "sig_ed": "Ed25519",
    "sig_slh": "SLH_DSA_PURE_SHA2_192S",
}


def H256(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 64) -> bytes:
    return HKDF(
        algorithm=hashes.SHA512(), length=length, salt=salt, info=info
    ).derive(ikm)


def combine_root(
    *,
    link: dict,
    bundle: dict,
    ek_a_pub: bytes,
    ct_s: bytes,
    ct_m: bytes,
    dh_parts: list[bytes],
    ss_s: bytes,
    ss_m: bytes,
    profile: int = PROFILE_ROBUST,
    alg_ids: dict | None = None,
) -> tuple[bytes, bytes]:
    """Combinatore AND dell'handshake ROBUST.

    transcript = H256(link || bundle || ek_A || ct_s || ct_m), dove link e
    bundle sono in CBOR deterministico RFC 8949. Le quattro componenti
    DH hanno lunghezza fissa di 32 byte, come i due segreti KEM.
    """
    if len(dh_parts) not in (3, 4):
        raise ValueError("servono tre o quattro segreti DH")
    if any(len(x) != 32 for x in (*dh_parts, ss_s, ss_m)):
        raise ValueError("segreto condiviso di lunghezza non valida")
    if not 0 <= profile <= 255:
        raise ValueError("profilo non valido")
    algorithms = ALG_IDS if alg_ids is None else alg_ids
    transcript = H256(
        protocol_dumps(link) + protocol_dumps(bundle) + ek_a_pub + ct_s + ct_m
    )
    ikm = (
        b"".join(dh_parts)
        + ss_s
        + ss_m
        + b"lateo/v1/init"
        + bytes([profile])
        + protocol_dumps(algorithms)
    )
    root = hkdf(ikm, salt=transcript, info=b"lateo/v1/root", length=64)
    return root, transcript


class Curve:
    """X25519 per identità DH, prekey e ratchet."""

    @staticmethod
    def generate() -> tuple[bytes, bytes]:
        sk = x25519.X25519PrivateKey.generate()
        pk = sk.public_key()
        return (
            pk.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            sk.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ),
        )

    @staticmethod
    def dh(sk: bytes, pk: bytes) -> bytes:
        priv = x25519.X25519PrivateKey.from_private_bytes(sk)
        pub = x25519.X25519PublicKey.from_public_bytes(pk)
        shared = priv.exchange(pub)
        if shared == b"\x00" * 32:
            raise ValueError("X25519: segreto interamente nullo")
        return shared


class EdSig:
    @staticmethod
    def generate() -> tuple[bytes, bytes]:
        sk = ed25519.Ed25519PrivateKey.generate()
        pk = sk.public_key()
        return (
            pk.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            sk.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            ),
        )

    @staticmethod
    def sign(sk: bytes, msg: bytes) -> bytes:
        return ed25519.Ed25519PrivateKey.from_private_bytes(sk).sign(msg)

    @staticmethod
    def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except Exception:
            return False


class Kem:
    """KEM del profilo ROBUST, con backend selezionato per identificatore."""

    def __init__(self, alg: str, secret_key: bytes | None = None):
        self.alg = alg
        if alg == MCELIECE_ALG_ID:
            self._kem = LibMcEliece6960119(secret_key)
        else:
            self._kem = oqs.KeyEncapsulation(alg, secret_key)
        self.pk = None
        self.sk = secret_key

    def generate(self) -> tuple[bytes, bytes]:
        self.pk = self._kem.generate_keypair()
        self.sk = self._kem.export_secret_key()
        return self.pk, self.sk

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        ct, ss = self._kem.encap_secret(pk)
        return ct, ss

    def decap(self, ct: bytes) -> bytes:
        return self._kem.decap_secret(ct)


class SlhSig:
    """SLH-DSA puro SHA2-192s, identificatore liboqs 0.18."""

    ALG = "SLH_DSA_PURE_SHA2_192S"

    def __init__(self, secret_key: bytes | None = None):
        self._sig = oqs.Signature(self.ALG, secret_key)
        self.pk = None
        self.sk = secret_key

    def generate(self) -> tuple[bytes, bytes]:
        self.pk = self._sig.generate_keypair()
        self.sk = self._sig.export_secret_key()
        return self.pk, self.sk

    def sign(self, msg: bytes) -> bytes:
        return self._sig.sign(msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        return self._sig.verify(msg, sig, pk)


def composite_sign(ed_sk: bytes, slh: SlhSig, msg: bytes) -> dict:
    """Due firme indipendenti e domain-separated; mai usata sui messaggi."""
    return {
        "suite": ALG_IDS["sig_composite"],
        "ed": EdSig.sign(ed_sk, b"lateo/v1/composite/ed25519\x00" + msg).hex(),
        "slh": slh.sign(b"lateo/v1/composite/slh-dsa\x00" + msg).hex(),
    }


def composite_verify(ed_pk: bytes, slh_pk: bytes, msg: bytes, sigs: dict) -> bool:
    """Verifica AND: suite sconosciuta o componente mancante implicano fallimento."""
    try:
        if sigs.get("suite") != ALG_IDS["sig_composite"]:
            return False
        ed_ok = EdSig.verify(
            ed_pk,
            b"lateo/v1/composite/ed25519\x00" + msg,
            bytes.fromhex(sigs["ed"]),
        )
        slh_ok = SlhSig().verify(
            slh_pk,
            b"lateo/v1/composite/slh-dsa\x00" + msg,
            bytes.fromhex(sigs["slh"]),
        )
        return ed_ok and slh_ok
    except Exception:
        return False


def aead_seal(
    key: bytes, ad: bytes, plaintext: bytes, *, nonce: bytes | None = None
) -> bytes:
    """Seal with a fresh nonce, or an explicit nonce for deterministic tests."""
    if nonce is None:
        nonce = os.urandom(12)
    if len(nonce) != 12:
        raise ValueError("ChaCha20-Poly1305 nonce must be 12 bytes")
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, ad)


def aead_open(key: bytes, ad: bytes, blob: bytes) -> bytes:
    if len(blob) < 12 + 16:
        raise ValueError("ciphertext AEAD troppo corto")
    nonce, ct = blob[:12], blob[12:]
    return ChaCha20Poly1305(key).decrypt(nonce, ct, ad)


def pad(data: bytes) -> bytes:
    """Prefisso di lunghezza e riempimento nullo a multipli di BLOCK."""
    if len(data) > 0xFFFFFFFF:
        raise ValueError("messaggio troppo grande")
    body = len(data).to_bytes(4, "big") + data
    rem = len(body) % BLOCK
    if rem:
        body += b"\x00" * (BLOCK - rem)
    return body


def unpad(data: bytes) -> bytes:
    if len(data) < BLOCK or len(data) % BLOCK:
        raise ValueError("padding non valido: dimensione blocco")
    n = int.from_bytes(data[:4], "big")
    if n > len(data) - 4:
        raise ValueError("padding non valido: lunghezza")
    if any(data[4 + n :]):
        raise ValueError("padding non valido: riempimento non nullo")
    return data[4 : 4 + n]
