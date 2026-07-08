"""Unit tests for the crypto layer (no database required)."""
import pytest

from app.services import crypto


def test_roundtrip():
    key = crypto.generate_link_key()
    ct, nonce, salt = crypto.encrypt("hunter2", key)
    assert ct != b"hunter2"
    assert crypto.decrypt(ct, nonce, salt, key) == "hunter2"


def test_wrong_key_fails():
    ct, nonce, salt = crypto.encrypt("s3cret", crypto.generate_link_key())
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(ct, nonce, salt, crypto.generate_link_key())


def test_passphrase_required():
    key = crypto.generate_link_key()
    ct, nonce, salt = crypto.encrypt("top-secret", key, passphrase="corgi")
    # Right link key but missing passphrase -> failure.
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(ct, nonce, salt, key)
    # Right link key + right passphrase -> success.
    assert crypto.decrypt(ct, nonce, salt, key, passphrase="corgi") == "top-secret"
    # Right link key + wrong passphrase -> failure.
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(ct, nonce, salt, key, passphrase="wrong")


def test_link_keys_are_unique():
    keys = {crypto.generate_link_key() for _ in range(100)}
    assert len(keys) == 100


def test_hash_is_stable_and_distinct():
    k = crypto.generate_link_key()
    assert crypto.hash_link_key(k) == crypto.hash_link_key(k)
    assert crypto.hash_link_key(k) != crypto.hash_link_key(crypto.generate_link_key())
