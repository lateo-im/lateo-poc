"""Shared loading and validation helpers for published foundational vectors."""
import json
from pathlib import Path

from cryptography.exceptions import InvalidTag


VECTOR_ROOT = Path(__file__).resolve().parents[1] / "test-vectors" / "robust"
VECTOR_FILES = {
    "deterministic-cbor": "deterministic-cbor-v1.json",
    "h256": "h256-v1.json",
    "hkdf": "hkdf-v1.json",
    "combiner": "combiner-v1.json",
    "merkle": "merkle-v1.json",
    "padding": "padding-v1.json",
    "aead": "aead-v1.json",
}
ERROR_TYPES = {
    "invalid-cbor": ValueError,
    "empty-opk-batch": ValueError,
    "invalid-authentication-path": ValueError,
    "invalid-padding": ValueError,
    "aead-authentication-failed": InvalidTag,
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
