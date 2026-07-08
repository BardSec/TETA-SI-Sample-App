"""Admin views: audit log and user management.

Admins see *metadata* only — the app is architecturally incapable of showing
secret plaintext without the link key, which is never stored.
"""
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.extensions import db
from app.decorators import admin_required
from app.models.secret import Secret
from app.models.user import ROLE_ADMIN, ROLE_MEMBER, User
from app.services import audit_service

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/audit")
@admin_required
def audit():
    entries = audit_service.recent(limit=300)
    return render_template("admin/audit.html", entries=entries)


@bp.route("/users")
@admin_required
def users():
    all_users = User.query.order_by(User.created_at.asc()).all()
    live_secret_count = Secret.query.count()
    return render_template(
        "admin/users.html", users=all_users, live_secret_count=live_secret_count
    )


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def set_role(user_id: int):
    user = db.session.get(User, user_id)
    if user is None:
        flash("User not found.", "danger")
        return redirect(url_for("admin.users"))

    role = request.form.get("role")
    if role not in (ROLE_ADMIN, ROLE_MEMBER):
        flash("Invalid role.", "danger")
        return redirect(url_for("admin.users"))

    if user.id == current_user.id and role != ROLE_ADMIN:
        flash("You cannot remove your own admin role.", "warning")
        return redirect(url_for("admin.users"))

    user.role = role
    db.session.commit()
    flash(f"Updated {user.email} to {role}.", "success")
    return redirect(url_for("admin.users"))
