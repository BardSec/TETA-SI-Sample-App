"""Authentication helpers.

Handles the get-or-create of a :class:`User` on login and the first-user admin
bootstrap based on the ADMIN_EMAILS config.
"""
from datetime import datetime, timezone

from flask import current_app

from app.extensions import db
from app.models.user import ROLE_ADMIN, ROLE_MEMBER, User


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def login_user_by_email(email: str, *, name: str | None = None,
                        provider: str = "dev") -> User:
    """Get-or-create a user for ``email`` and stamp the login time.

    Any email present in ADMIN_EMAILS is (re)granted the admin role on login, so
    the district's admins are always correct even if the list changes later.
    """
    email = email.strip().lower()
    user = User.query.filter_by(email=email).first()
    is_admin_email = email in current_app.config["ADMIN_EMAILS"]

    if user is None:
        user = User(
            email=email,
            name=name or email.split("@")[0],
            role=ROLE_ADMIN if is_admin_email else ROLE_MEMBER,
            auth_provider=provider,
        )
        db.session.add(user)
    else:
        if name and not user.name:
            user.name = name
        user.auth_provider = provider
        if is_admin_email and user.role != ROLE_ADMIN:
            user.role = ROLE_ADMIN

    user.last_login_at = _utcnow()
    db.session.commit()
    return user
