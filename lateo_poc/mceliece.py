"""Minimal ctypes adapter for libmceliece's non-`pc` 6960119 KEM.

The public method shape mirrors liboqs-python's KeyEncapsulation API so the
protocol-level ``Kem`` wrapper can select a backend without changing semantics.
"""

import ctypes
from functools import lru_cache

ALG_ID = "Classic-McEliece-6960119"
PUBLIC_KEY_BYTES = 1_047_319
SECRET_KEY_BYTES = 13_948
CIPHERTEXT_BYTES = 194
SHARED_SECRET_BYTES = 32


@lru_cache(maxsize=1)
def _library() -> ctypes.CDLL:
    try:
        library = ctypes.CDLL("libmceliece.so.1")
    except OSError as exc:
        raise RuntimeError(
            "cannot load libmceliece.so.1; run bootstrap.py and export the "
            "documented LD_LIBRARY_PATH before importing lateo_poc"
        ) from exc
    pointer = ctypes.c_void_p
    library.mceliece_kem_6960119_keypair.argtypes = [pointer, pointer]
    library.mceliece_kem_6960119_keypair.restype = None
    library.mceliece_kem_6960119_enc.argtypes = [pointer, pointer, pointer]
    library.mceliece_kem_6960119_enc.restype = ctypes.c_int
    library.mceliece_kem_6960119_dec.argtypes = [pointer, pointer, pointer]
    library.mceliece_kem_6960119_dec.restype = ctypes.c_int
    return library


def _input_buffer(data: bytes, expected: int, name: str) -> ctypes.Array:
    if not isinstance(data, bytes) or len(data) != expected:
        raise ValueError(f"{name} must be exactly {expected} bytes")
    return ctypes.create_string_buffer(data, expected)


class LibMcEliece6960119:
    """Stateless libmceliece operations with liboqs-python-compatible methods."""

    def __init__(self, secret_key: bytes | None = None):
        if secret_key is not None:
            _input_buffer(secret_key, SECRET_KEY_BYTES, "McEliece secret key")
        self._secret_key = secret_key
        self._public_key = None
        self._lib = _library()

    def generate_keypair(self) -> bytes:
        public_key = ctypes.create_string_buffer(PUBLIC_KEY_BYTES)
        secret_key = ctypes.create_string_buffer(SECRET_KEY_BYTES)
        self._lib.mceliece_kem_6960119_keypair(public_key, secret_key)
        self._public_key = public_key.raw
        self._secret_key = secret_key.raw
        return self._public_key

    def export_secret_key(self) -> bytes:
        if self._secret_key is None:
            raise ValueError("McEliece secret key is not available before key generation")
        return self._secret_key

    def encap_secret(self, public_key: bytes) -> tuple[bytes, bytes]:
        public = _input_buffer(public_key, PUBLIC_KEY_BYTES, "McEliece public key")
        ciphertext = ctypes.create_string_buffer(CIPHERTEXT_BYTES)
        shared_secret = ctypes.create_string_buffer(SHARED_SECRET_BYTES)
        result = self._lib.mceliece_kem_6960119_enc(ciphertext, shared_secret, public)
        if result != 0:
            raise ValueError("libmceliece rejected the public key encoding")
        return ciphertext.raw, shared_secret.raw

    def decap_secret(self, ciphertext: bytes) -> bytes:
        if self._secret_key is None:
            raise ValueError("McEliece decapsulation requires a secret key")
        secret_key = _input_buffer(
            self._secret_key, SECRET_KEY_BYTES, "McEliece secret key"
        )
        ciphertext_buffer = _input_buffer(
            ciphertext, CIPHERTEXT_BYTES, "McEliece ciphertext"
        )
        shared_secret = ctypes.create_string_buffer(SHARED_SECRET_BYTES)
        result = self._lib.mceliece_kem_6960119_dec(
            shared_secret, ciphertext_buffer, secret_key
        )
        if result != 0:
            raise ValueError("libmceliece rejected the ciphertext encoding")
        return shared_secret.raw
