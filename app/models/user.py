"""User model.

Team members who sign in (via SSO or dev login) to create secrets. Recipients
who merely open a share link are anonymous and never become users.
"""
from datetime import datetime, timezone

from flask_login import UserMixin

from app.extensions import db

ROLE_ADMIN = "admin"
ROLE_MEMBER = "member"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(320), unique=True, nullable=False, index=True)
    name = db.Column(db.String(255))
    role = db.Column(db.String(32), nullable=False, default=ROLE_MEMBER)
    auth_provider = db.Column(db.String(32), nullable=False, default="dev")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True))

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN

    def __repr__(self) -> str:
        return f"<User {self.email} ({self.role})>"
