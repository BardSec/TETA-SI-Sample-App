"""Secret lifecycle service — all business logic for creating and revealing.

Routes stay thin; every rule about expiry, view limits, burning, and auditing
lives here.
"""
from datetime import datetime, timedelta, timezone

from flask import current_app

from app.extensions import db
from app.models.audit import (
    ACTION_BURN,
    ACTION_CREATE,
    ACTION_EXPIRE_PURGE,
    ACTION_VIEW,
)
from app.models.secret import Secret
from app.services import audit_service, crypto


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecretNotAvailable(Exception):
    """Secret is missing, expired, or already burned."""


class SecretDecryptionFailed(Exception):
    """Wrong link key or passphrase."""


def create_secret(*, plaintext: str, creator_email: str, ttl_seconds: int,
                   max_views: int | None, label: str | None = None,
                   passphrase: str | None = None):
    """Create and persist an encrypted secret.

    Returns ``(secret, link_key)``. The link key is returned exactly once here
    and never stored — the caller is responsible for handing it to the creator.
    """
    max_len = current_app.config["MAX_SECRET_LENGTH"]
    if not plaintext:
        raise ValueError("Secret text is required.")
    if len(plaintext) > max_len:
        raise ValueError(f"Secret exceeds the maximum length of {max_len} characters.")

    ttl_seconds = min(int(ttl_seconds), current_app.config["MAX_TTL_SECONDS"])
    if ttl_seconds <= 0:
        raise ValueError("Expiry must be in the future.")

    if max_views is not None and max_views < 1:
        raise ValueError("View limit must be at least 1.")

    passphrase = passphrase or None
    link_key = crypto.generate_link_key()
    ciphertext, nonce, salt = crypto.encrypt(plaintext, link_key, passphrase)

    secret = Secret(
        token_hash=crypto.hash_link_key(link_key),
        ciphertext=ciphertext,
        nonce=nonce,
        salt=salt,
        has_passphrase=bool(passphrase),
        label=(label or None),
        created_by_email=creator_email,
        expires_at=_utcnow() + timedelta(seconds=ttl_seconds),
        max_views=max_views,
    )
    db.session.add(secret)
    db.session.flush()  # assign secret.id before we log it

    audit_service.record(
        ACTION_CREATE,
        actor_email=creator_email,
        secret_id=secret.id,
        detail=f"ttl={ttl_seconds}s max_views={max_views} passphrase={bool(passphrase)}",
        commit=False,
    )
    db.session.commit()
    return secret, link_key


def get_secret(secret_id: str) -> Secret | None:
    return db.session.get(Secret, secret_id)


def reveal_secret(*, secret_id: str, link_key: str, passphrase: str | None = None,
                  actor_email: str | None = None) -> str:
    """Decrypt and return plaintext, applying view accounting and burning.

    Raises :class:`SecretNotAvailable` if missing/expired/exhausted, or
    :class:`SecretDecryptionFailed` on a bad key/passphrase. This is the only
    place that increments views and deletes burned secrets.
    """
    secret = get_secret(secret_id)
    if secret is None or not secret.is_available:
        # Opportunistically clean up a found-but-dead record.
        if secret is not None:
            db.session.delete(secret)
            db.session.commit()
        raise SecretNotAvailable()

    # Cheap tamper check before the (deliberately slow) scrypt derivation.
    if crypto.hash_link_key(link_key) != secret.token_hash:
        audit_service.record(
            ACTION_VIEW, actor_email=actor_email, secret_id=secret.id,
            detail="failed: key mismatch",
        )
        raise SecretDecryptionFailed()

    try:
        plaintext = crypto.decrypt(
            secret.ciphertext, secret.nonce, secret.salt, link_key, passphrase
        )
    except crypto.DecryptionError:
        audit_service.record(
            ACTION_VIEW, actor_email=actor_email, secret_id=secret.id,
            detail="failed: bad passphrase" if secret.has_passphrase else "failed: decrypt",
        )
        raise SecretDecryptionFailed()

    # Successful reveal — count it and burn if the view budget is spent.
    secret.view_count += 1
    audit_service.record(
        ACTION_VIEW, actor_email=actor_email, secret_id=secret.id,
        detail=f"view {secret.view_count}"
        + (f"/{secret.max_views}" if secret.max_views else ""),
        commit=False,
    )
    if secret.is_exhausted:
        audit_service.record(
            ACTION_BURN, actor_email=actor_email, secret_id=secret.id,
            detail="view limit reached", commit=False,
        )
        db.session.delete(secret)

    db.session.commit()
    return plaintext


def secrets_for(creator_email: str) -> list[Secret]:
    """Metadata list of a member's own (still-live) secrets, newest first."""
    return (
        Secret.query.filter_by(created_by_email=creator_email)
        .order_by(Secret.created_at.desc())
        .all()
    )


def delete_secret(secret_id: str, *, actor_email: str | None = None) -> bool:
    secret = get_secret(secret_id)
    if secret is None:
        return False
    db.session.delete(secret)
    audit_service.record(
        ACTION_BURN, actor_email=actor_email, secret_id=secret_id,
        detail="manually deleted", commit=False,
    )
    db.session.commit()
    return True


def purge_expired() -> int:
    """Delete all expired secrets. Returns the number removed.

    Called on a schedule (or via the ``purge-expired`` CLI command). Reveal-time
    cleanup handles the common case; this catches secrets that expire without
    ever being opened.
    """
    now = _utcnow()
    expired = Secret.query.filter(Secret.expires_at <= now).all()
    count = len(expired)
    for secret in expired:
        db.session.delete(secret)
    if count:
        audit_service.record(
            ACTION_EXPIRE_PURGE, detail=f"purged {count} expired secret(s)", commit=False,
        )
    db.session.commit()
    return count
