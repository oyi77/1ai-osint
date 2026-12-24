"""Unit tests for Rust-accelerated vault cryptography and hashing."""

import hashlib
import os

import pytest

from src.case.accel import fast_sha256, is_accelerated
from src.case.vault import CorruptedVaultError, _decrypt, _encrypt


def test_accel_status():
    """Verify accelerator loader is active."""
    assert is_accelerated() is True


def test_sha256_equivalence():
    """Fast SHA-256 matches hashlib output across varied payload sizes."""
    payloads = [
        b"",
        b"a",
        b"The quick brown fox jumps over the lazy dog",
        os.urandom(1024),
        os.urandom(65536),
    ]
    for p in payloads:
        expected = hashlib.sha256(p).hexdigest()
        actual = fast_sha256(p)
        assert actual == expected, f"SHA-256 mismatch for payload size {len(p)}"


def test_encrypt_decrypt_roundtrip():
    """Vault encrypt/decrypt roundtrips correctly."""
    key = os.urandom(32)
    payloads = [
        b"",
        b"secret evidence text",
        os.urandom(1024),
        os.urandom(131072),
    ]
    for p in payloads:
        blob = _encrypt(p, key)
        assert blob.startswith(b"OINTVAULT1")
        decrypted = _decrypt(blob, key)
        assert decrypted == p


def test_decrypt_corrupted_blob():
    """Tampered ciphertext or altered tag raises CorruptedVaultError."""
    key = os.urandom(32)
    blob = bytearray(_encrypt(b"important evidence", key))
    # Corrupt last byte (in tag)
    blob[-1] ^= 0x01
    with pytest.raises(CorruptedVaultError):
        _decrypt(bytes(blob), key)

    # Wrong key
    wrong_key = os.urandom(32)
    with pytest.raises(CorruptedVaultError):
        _decrypt(_encrypt(b"important evidence", key), wrong_key)


def test_invalid_magic():
    """Blob with bad magic prefix is rejected."""
    key = os.urandom(32)
    blob = b"BADMAGIC01" + os.urandom(50)
    with pytest.raises(CorruptedVaultError):
        _decrypt(blob, key)
