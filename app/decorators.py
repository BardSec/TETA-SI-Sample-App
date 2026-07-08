"""Authorization decorators."""
from functools import wraps

from flask import abort
from flask_login import current_user


def role_required(*roles):
    """Require the current user to hold one of ``roles`` (and be authenticated)."""

    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def admin_required(view):
    return role_required("admin")(view)
