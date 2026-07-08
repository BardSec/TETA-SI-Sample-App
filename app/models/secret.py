"""Secret model.

Stores only ciphertext and the parameters needed to decrypt *given the link
key*. The link key itself lives in the URL fragment and is never persisted, so
a database dump on its own cannot reveal any secret's contents.
"""
import uuid
from datetime import datetime, timezone

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _gen_id() -> str:
    # URL-safe, unguessable public identifier used in the share link path.
    return uuid.uuid4().hex


class Secret(db.Model):
    __tablename__ = "secrets"

    id = db.Column(db.String(32), primary_key=True, default=_gen_id)

    # SHA-256 of the link key, used to detect a tampered/incorrect id<->key pair
    # before we attempt (and time) an expensive decryption. Not sufficient alone
    # to decrypt anything.
    token_hash = db.Column(db.String(64), nullable=False)

    ciphertext = db.Column(db.LargeBinary, nullable=False)
    nonce = db.Column(db.LargeBinary, nullable=False)
    salt = db.Column(db.LargeBinary, nullable=False)
    has_passphrase = db.Column(db.Boolean, nullable=False, default=False)

    # Non-sensitive label the creator can set to recognise the secret in their list.
    label = db.Column(db.String(200))

    created_by_email = db.Column(db.String(320), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)

    # None => limited only by expiry. Otherwise burn once view_count reaches it.
    max_views = db.Column(db.Integer)
    view_count = db.Column(db.Integer, nullable=False, default=0)

    def _aware_expiry(self) -> datetime:
        # SQLAlchemy may return naive datetimes depending on the driver; normalise.
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return exp

    @property
    def is_expired(self) -> bool:
        return _utcnow() >= self._aware_expiry()

    @property
    def is_exhausted(self) -> bool:
        return self.max_views is not None and self.view_count >= self.max_views

    @property
    def is_available(self) -> bool:
        return not self.is_expired and not self.is_exhausted

    @property
    def views_remaining(self):
        if self.max_views is None:
            return None
        return max(0, self.max_views - self.view_count)

    def __repr__(self) -> str:
        return f"<Secret {self.id} exp={self.expires_at.isoformat()}>"
