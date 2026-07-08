"""Dashboard: a member's own live secrets."""
from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.services import secret_service

bp = Blueprint("main", __name__)


@bp.route("/")
@login_required
def dashboard():
    secrets = secret_service.secrets_for(current_user.email)
    return render_template("main/dashboard.html", secrets=secrets)


@bp.route("/healthz")
def healthz():
    # Unauthenticated liveness probe for container orchestration.
    return {"status": "ok"}
