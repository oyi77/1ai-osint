"""Rust-accelerated cryptographic routines with transparent Python fallback.

Accelerates:
- SHA-256 calculation for large evidence payloads.
- AES-256-GCM authenticated encryption/decryption for the case vault.
- Automatic fallback to standard Python hashlib and cryptography AESGCM.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

logger = logging.getLogger(__name__)

_MAGIC = b"OINTVAULT1"
_NONCE_LEN = 12
_TAG_LEN = 16
_KEY_LEN = 32

_lib: Optional[ctypes.CDLL] = None
_is_accel: bool = False


def _find_lib() -> Optional[Path]:
    base_dir = Path(__file__).resolve().parent.parent.parent
    candidates = [
        base_dir / "crates" / "vault_accel" / "target" / "release" / "libvault_accel.so",
        base_dir / "crates" / "vault_accel" / "target" / "release" / "libvault_accel.dylib",
        base_dir / "crates" / "vault_accel" / "target" / "release" / "vault_accel.dll",
        base_dir / "src" / "case" / "libvault_accel.so",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


try:
    _lib_path = _find_lib()
    if _lib_path is not None:
        _loaded = ctypes.CDLL(str(_lib_path))
        # Verify symbol existence
        _loaded.vault_accel_version.restype = ctypes.c_uint32
        _loaded.vault_accel_version.argtypes = []
        if _loaded.vault_accel_version() >= 1:
            # Set up argtypes and restypes
            _loaded.vault_sha256.restype = ctypes.c_int32
            _loaded.vault_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]

            _loaded.vault_sha256_hex.restype = ctypes.c_int32
            _loaded.vault_sha256_hex.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]

            _loaded.vault_encrypt_aes256_gcm.restype = ctypes.c_int32
            _loaded.vault_encrypt_aes256_gcm.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_size_t),
            ]

            _loaded.vault_decrypt_aes256_gcm.restype = ctypes.c_int32
            _loaded.vault_decrypt_aes256_gcm.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_size_t),
            ]

            _loaded.vault_decrypt_blob.restype = ctypes.c_int32
            _loaded.vault_decrypt_blob.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_size_t,
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.c_size_t),
            ]

            _lib = _loaded
            _is_accel = True
            logger.debug("vault_accel: loaded native Rust acceleration from %s", _lib_path)
except Exception as exc:
    logger.debug("vault_accel: native loading failed, falling back to Python (%s)", exc)
    _lib = None
    _is_accel = False


def is_accelerated() -> bool:
    """Return True if Rust native acceleration is active."""
    return _is_accel


def fast_sha256(data: bytes) -> str:
    """Compute lowercase hex SHA-256 using Rust SIMD if available, else hashlib."""
    if _lib is not None:
        out_buf = ctypes.create_string_buffer(64)
        rc = _lib.vault_sha256_hex(data, len(data), out_buf)
        if rc == 0:
            return out_buf.value.decode("ascii")
    return hashlib.sha256(data).hexdigest()


def fast_encrypt(content: bytes, key: bytes, magic: bytes = _MAGIC) -> bytes:
    """Encrypt plaintext using AES-256-GCM. Prepends magic + 12-byte nonce."""
    nonce = os.urandom(_NONCE_LEN)
    if _lib is not None:
        required_len = len(content) + _TAG_LEN
        out_buf = ctypes.create_string_buffer(required_len)
        out_len = ctypes.c_size_t(required_len)
        rc = _lib.vault_encrypt_aes256_gcm(
            key,
            nonce,
            content,
            len(content),
            out_buf,
            ctypes.byref(out_len),
        )
        if rc == 0:
            return magic + nonce + out_buf.raw[: out_len.value]

    # Python fallback
    ct = AESGCM(key).encrypt(nonce, content, None)
    return magic + nonce + ct


def fast_decrypt(blob: bytes, key: bytes, magic: bytes = _MAGIC) -> bytes:
    """Decrypt authenticated AES-256-GCM blob. Raises ValueError on corruption."""
    min_len = len(magic) + _NONCE_LEN + _TAG_LEN
    if len(blob) < min_len or not blob.startswith(magic):
        raise ValueError("Invalid vault ciphertext format")

    if _lib is not None:
        expected_len = len(blob) - len(magic) - _NONCE_LEN - _TAG_LEN
        out_buf = ctypes.create_string_buffer(max(expected_len, 1))
        out_len = ctypes.c_size_t(len(out_buf))
        rc = _lib.vault_decrypt_blob(
            key,
            blob,
            len(blob),
            out_buf,
            ctypes.byref(out_len),
        )
        if rc == 0:
            return out_buf.raw[: out_len.value]
        if rc in (-6, -11):
            raise ValueError("Authentication failed: evidence was tampered with or key changed")

    # Python fallback
    payload = blob[len(magic) :]
    nonce, ct = payload[:_NONCE_LEN], payload[_NONCE_LEN:]
    try:
        return AESGCM(key).decrypt(nonce, ct, None)
    except InvalidTag as exc:
        raise ValueError("Authentication failed: evidence was tampered with or key changed") from exc
