"""Cryptography helpers for secret storage.

Design goals
------------
* **Zero server-stored key material.** Each secret is encrypted with a key
  derived from a high-entropy "link key" that is delivered to the recipient in
  the URL *fragment* (`.../s/<id>#<link_key>`). Fragments are never sent to the
  server, kept in logs, or included in the Referer header. We persist only the
  ciphertext, nonce, and KDF salt — never the link key.
* **Confidentiality + integrity.** AES-256-GCM is authenticated encryption, so a
  wrong key (or tampered ciphertext) fails loudly with ``InvalidTag`` rather than
  returning garbage. This doubles as verification that the correct key/passphrase
  was supplied.
* **Optional passphrase.** When set, it is mixed into key derivation, so even a
  leaked link cannot be opened without the out-of-band passphrase.

A database compromise alone therefore yields no plaintext: without the link key
(which lives only in the URL), the scrypt-derived AES key cannot be reconstructed.
"""
import hashlib
import os
import secrets as _secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# scrypt cost parameters. n must be a power of two; these are a reasonable
# interactive-latency tradeoff for a per-reveal derivation.
_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LEN = 32  # AES-256
_SALT_LEN = 16
_NONCE_LEN = 12


class DecryptionError(Exception):
    """Raised when a secret cannot be decrypted (wrong key or passphrase)."""


def generate_link_key() -> str:
    """Return a fresh URL-safe high-entropy link key (~256 bits)."""
    return _secrets.token_urlsafe(32)


def hash_link_key(link_key: str) -> str:
    """SHA-256 hex digest of the link key, for cheap pre-decrypt validation."""
    return hashlib.sha256(link_key.encode("utf-8")).hexdigest()


def _derive_key(link_key: str, passphrase: str | None, salt: bytes) -> bytes:
    # Bind the passphrase (if any) into the derived key. A NUL separator keeps
    # the two inputs unambiguous.
    material = link_key.encode("utf-8")
    if passphrase:
        material += b"\x00" + passphrase.encode("utf-8")
    kdf = Scrypt(salt=salt, length=_KEY_LEN, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(material)


def encrypt(plaintext: str, link_key: str, passphrase: str | None = None):
    """Encrypt ``plaintext``.

    Returns ``(ciphertext, nonce, salt)`` — all opaque bytes safe to persist.
    """
    salt = os.urandom(_SALT_LEN)
    nonce = os.urandom(_NONCE_LEN)
    key = _derive_key(link_key, passphrase, salt)
    aes = AESGCM(key)
    ciphertext = aes.encrypt(nonce, plaintext.encode("utf-8"), None)
    return ciphertext, nonce, salt


def decrypt(ciphertext: bytes, nonce: bytes, salt: bytes, link_key: str,
            passphrase: str | None = None) -> str:
    """Decrypt and return plaintext, or raise :class:`DecryptionError`."""
    key = _derive_key(link_key, passphrase, salt)
    aes = AESGCM(key)
    try:
        plaintext = aes.decrypt(nonce, ciphertext, None)
    except Exception as exc:  # cryptography raises InvalidTag on any mismatch
        raise DecryptionError("Wrong key or passphrase, or corrupted data") from exc
    return plaintext.decode("utf-8")
