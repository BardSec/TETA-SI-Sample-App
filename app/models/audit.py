"""Audit log.

Records metadata about secret lifecycle events for accountability. It never
stores plaintext or the link key — only who/what/when, so it is safe to retain.
"""
from datetime import datetime, timezone

from app.extensions import db


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Action constants.
ACTION_CREATE = "create"
ACTION_VIEW = "view"
ACTION_BURN = "burn"
ACTION_DENIED = "denied"
ACTION_EXPIRE_PURGE = "expire_purge"


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow, index=True)
    action = db.Column(db.String(32), nullable=False, index=True)

    # Email of the acting team member, or None for anonymous recipients.
    actor_email = db.Column(db.String(320))
    secret_id = db.Column(db.String(32), index=True)
    detail = db.Column(db.String(500))
    ip_address = db.Column(db.String(64))

    def __repr__(self) -> str:
        return f"<AuditLog {self.action} {self.secret_id} @ {self.timestamp.isoformat()}>"
