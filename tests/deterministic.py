"""Test-only deterministic inputs and recorded public PQ fixtures.

This module is deliberately outside the production package. Its key generators,
byte streams, and recorded adapters must never be used as production providers.
"""
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from lateo_poc.client import ProtocolTestHooks
from lateo_poc.crypto_core import Kem

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "protocol-randomness.json"


class DeterministicBytes:
    """Expand a public test seed into a repeatable byte stream."""

    def __init__(self, seed_hex: str):
        self._seed = bytes.fromhex(seed_hex)
        self._counter = 0

    def __call__(self, length: int) -> bytes:
        if length < 0:
            raise ValueError("negative test byte count")
        output = bytearray()
        while len(output) < length:
            block = hashlib.sha256(
                b"lateo/test-only/randomness\x00"
                + self._seed
                + self._counter.to_bytes(8, "big")
            ).digest()
            self._counter += 1
            output.extend(block)
        return bytes(output[:length])


class DeterministicCurve:
    """X25519 key generation from a public test-only seed."""

    def __init__(self, seed_hex: str):
        self._bytes = DeterministicBytes(seed_hex)

    def generate(self) -> tuple[bytes, bytes]:
        sk_bytes = self._bytes(32)
        sk = x25519.X25519PrivateKey.from_private_bytes(sk_bytes)
        pk = sk.public_key()
        return (
            pk.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            sk_bytes,
        )


class DeterministicEdSig:
    """Ed25519 key generation from a public test-only seed."""

    def __init__(self, seed_hex: str):
        self._bytes = DeterministicBytes(seed_hex)

    def generate(self) -> tuple[bytes, bytes]:
        sk_bytes = self._bytes(32)
        sk = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        pk = sk.public_key()
        return (
            pk.public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            ),
            sk_bytes,
        )


class RecordedKemFactory:
    """Replay recorded encapsulations and use real decapsulation as a check."""

    def __init__(self, fixture: dict):
        self._records = fixture["kems"]
        self._indices = {alg: 0 for alg in self._records}
        # Test-only observability counters for the aggregate-cost tests
        # (design §16 item 12); they never influence any recorded operation.
        self.encap_count = 0
        self.decap_count = 0

    def __call__(self, alg: str, secret_key: bytes | None = None):
        return RecordedKem(self, alg, secret_key)

    def next_encapsulation(self, alg: str, pk: bytes) -> tuple[bytes, bytes]:
        record = self._records[alg]
        if pk != bytes.fromhex(record["public_key_hex"]):
            raise AssertionError(f"unexpected {alg} test public key")
        index = self._indices[alg]
        try:
            encapsulation = record["encapsulations"][index]
        except IndexError as exc:
            raise AssertionError(f"exhausted {alg} recorded encapsulations") from exc
        self._indices[alg] += 1
        self.encap_count += 1
        return (
            bytes.fromhex(encapsulation["ciphertext_hex"]),
            bytes.fromhex(encapsulation["shared_secret_hex"]),
        )

    def check_decapsulation(self, alg: str, ct: bytes, ss: bytes) -> None:
        matches = [
            item
            for item in self._records[alg]["encapsulations"]
            if bytes.fromhex(item["ciphertext_hex"]) == ct
        ]
        if len(matches) != 1:
            raise AssertionError(f"unknown or ambiguous {alg} recorded ciphertext")
        if ss != bytes.fromhex(matches[0]["shared_secret_hex"]):
            raise AssertionError(f"{alg} decapsulation differs from its recording")

    def assert_exhausted(self) -> None:
        for alg, index in self._indices.items():
            expected = len(self._records[alg]["encapsulations"])
            if index != expected:
                raise AssertionError(
                    f"{alg} consumed {index} of {expected} recorded encapsulations"
                )


class RecordedKem:
    def __init__(
        self,
        factory: RecordedKemFactory,
        alg: str,
        secret_key: bytes | None = None,
    ):
        self.factory = factory
        self.alg = alg
        self.pk = None
        self.sk = secret_key

    def generate(self) -> tuple[bytes, bytes]:
        record = self.factory._records[self.alg]
        self.pk = bytes.fromhex(record["public_key_hex"])
        self.sk = bytes.fromhex(record["secret_key_hex"])
        return self.pk, self.sk

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        return self.factory.next_encapsulation(self.alg, pk)

    def decap(self, ct: bytes) -> bytes:
        if self.sk is None:
            raise AssertionError("recorded decapsulation requires its test secret key")
        ss = Kem(self.alg, self.sk).decap(ct)
        self.factory.check_decapsulation(self.alg, ct, ss)
        self.factory.decap_count += 1
        return ss


class RecordedSlhFactory:
    """Replay recorded SLH-DSA keypairs and signatures."""

    def __init__(self, fixture: dict):
        self._record = fixture["slh_dsa"]

    def __call__(self, secret_key: bytes | None = None):
        if secret_key is not None and secret_key != bytes.fromhex(
            self._record["secret_key_hex"]
        ):
            raise AssertionError("unexpected SLH-DSA test secret key")
        return RecordedSlh(self._record)


class RecordedSlh:
    def __init__(self, record: dict):
        self._record = record
        self.pk = None
        self.sk = None

    def generate(self) -> tuple[bytes, bytes]:
        self.pk = bytes.fromhex(self._record["public_key_hex"])
        self.sk = bytes.fromhex(self._record["secret_key_hex"])
        return self.pk, self.sk

    def sign(self, msg: bytes) -> bytes:
        digest = hashlib.sha256(msg).hexdigest()
        try:
            signature = self._record["signatures"][digest]
        except KeyError as exc:
            raise AssertionError(f"no recorded SLH-DSA signature for {digest}") from exc
        return bytes.fromhex(signature)


def load_fixture() -> dict:
    with FIXTURE_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def make_test_hooks(fixture: dict) -> ProtocolTestHooks:
    seeds = fixture["seeds"]
    return ProtocolTestHooks(
        entropy=DeterministicBytes(seeds["entropy_hex"]),
        nonce=DeterministicBytes(seeds["nonce_hex"]),
        curve=DeterministicCurve(seeds["curve_hex"]),
        ed_sig=DeterministicEdSig(seeds["ed25519_hex"]),
        kem=RecordedKemFactory(fixture),
        slh_sig=RecordedSlhFactory(fixture),
    )
