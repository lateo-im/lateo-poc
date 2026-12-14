"""Shared loading and validation helpers for published vector manifests."""
import json
from pathlib import Path

from cryptography.exceptions import InvalidTag

from lateo_poc.client import (
    AuthenticationError,
    DesynchronizationError,
    FingerprintError,
    PendingOverflowError,
    ProfileError,
    ProtocolError,
    ReplayError,
)


VECTOR_ROOT = Path(__file__).resolve().parents[1] / "test-vectors" / "robust"
# The active manifest per component. Archived manifests stay in the
# directory under manifest-registry.json hash-integrity consumption and
# have no behavioral consumer (design §17).
VECTOR_FILES = {
    "deterministic-cbor": "deterministic-cbor-v1.json",
    "h256": "h256-v1.json",
    "hkdf": "hkdf-v1.json",
    "combiner": "combiner-v1.json",
    "merkle": "merkle-v1.json",
    "padding": "padding-v1.json",
    "aead": "aead-v1.json",
    "handshake": "handshake-v1.json",
    "ratchet": "ratchet-v2.json",
}
# Foundational manifests cover isolated building blocks; protocol manifests
# cover composed end-to-end scenarios.
MANIFEST_FORMATS = {
    "deterministic-cbor": "lateo-robust-foundational-vectors",
    "h256": "lateo-robust-foundational-vectors",
    "hkdf": "lateo-robust-foundational-vectors",
    "combiner": "lateo-robust-foundational-vectors",
    "merkle": "lateo-robust-foundational-vectors",
    "padding": "lateo-robust-foundational-vectors",
    "aead": "lateo-robust-foundational-vectors",
    "handshake": "lateo-robust-protocol-vectors",
    "ratchet": "lateo-robust-protocol-vectors",
}
ERROR_TYPES = {
    "invalid-cbor": ValueError,
    "empty-opk-batch": ValueError,
    "invalid-authentication-path": ValueError,
    "invalid-padding": ValueError,
    "aead-authentication-failed": InvalidTag,
    "fingerprint-mismatch": FingerprintError,
    "algorithm-downgrade": ProfileError,
    "init-authentication-failed": AuthenticationError,
    "opk-already-consumed": ProtocolError,
    "message-replay": ReplayError,
    "message-out-of-order": ProtocolError,
    "message-desynchronized": DesynchronizationError,
    "pending-store-overflow": PendingOverflowError,
    "message-authentication-failed": AuthenticationError,
}


def load_manifest(component):
    filename = VECTOR_FILES[component]
    with (VECTOR_ROOT / filename).open(encoding="utf-8") as stream:
        return json.load(stream)


def protocol_value(value):
    """Convert manifest-only byte wrappers to the POC protocol data model."""
    if isinstance(value, list):
        return [protocol_value(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {"$bytes"}:
            return bytes.fromhex(value["$bytes"])
        return {key: protocol_value(item) for key, item in value.items()}
    return value
