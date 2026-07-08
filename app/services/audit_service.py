"""Audit logging service.

Thin helper so routes never touch the ORM directly and so we have a single place
that guarantees we only ever log metadata (never plaintext / link keys).
"""
from flask import has_request_context, request

from app.extensions import db
from app.models.audit import AuditLog


def _client_ip() -> str | None:
    if not has_request_context():
        return None
    # ProxyFix normalises X-Forwarded-For into remote_addr behind the reverse proxy.
    return request.remote_addr


def record(action: str, *, actor_email: str | None = None, secret_id: str | None = None,
           detail: str | None = None, commit: bool = True) -> AuditLog:
    entry = AuditLog(
        action=action,
        actor_email=actor_email,
        secret_id=secret_id,
        detail=detail,
        ip_address=_client_ip(),
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def recent(limit: int = 200) -> list[AuditLog]:
    return (
        AuditLog.query.order_by(AuditLog.timestamp.desc()).limit(limit).all()
    )
