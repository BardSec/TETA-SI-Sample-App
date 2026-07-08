"""Authentication routes: dev login fallback + Google/Microsoft SSO."""
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import login_required, login_user, logout_user

from app.oauth import oauth
from app.services import auth_service

bp = Blueprint("auth", __name__)


def _safe_next() -> str:
    """Return a safe post-login redirect target (never off-site)."""
    nxt = request.args.get("next") or ""
    if nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return url_for("main.dashboard")


@bp.route("/login")
def login():
    cfg = current_app.config
    return render_template(
        "auth/login.html",
        google_enabled=bool(cfg.get("GOOGLE_CLIENT_ID")),
        microsoft_enabled=bool(cfg.get("MICROSOFT_CLIENT_ID")),
        dev_login_enabled=not (cfg.get("GOOGLE_CLIENT_ID") or cfg.get("MICROSOFT_CLIENT_ID")),
        next=request.args.get("next", ""),
    )


@bp.route("/login/dev", methods=["POST"])
def dev_login():
    """Email-only login used when no SSO provider is configured."""
    cfg = current_app.config
    if cfg.get("GOOGLE_CLIENT_ID") or cfg.get("MICROSOFT_CLIENT_ID"):
        # Refuse the dev shortcut whenever real SSO is configured.
        abort(404)

    email = (request.form.get("email") or "").strip().lower()
    name = (request.form.get("name") or "").strip()
    if not email or "@" not in email:
        flash("Enter a valid email address.", "danger")
        return redirect(url_for("auth.login"))

    user = auth_service.login_user_by_email(email, name=name or None, provider="dev")
    login_user(user)
    flash(f"Signed in as {user.email}.", "success")
    return redirect(_safe_next())


@bp.route("/login/<provider>")
def sso_login(provider: str):
    client = oauth.create_client(provider)
    if client is None:
        abort(404)
    redirect_uri = url_for("auth.sso_callback", provider=provider, _external=True)
    return client.authorize_redirect(redirect_uri)


@bp.route("/auth/<provider>/callback")
def sso_callback(provider: str):
    client = oauth.create_client(provider)
    if client is None:
        abort(404)

    token = client.authorize_access_token()
    userinfo = token.get("userinfo") or client.userinfo()
    email = (userinfo.get("email") or userinfo.get("preferred_username") or "").lower()
    name = userinfo.get("name")
    if not email:
        flash("Your identity provider did not return an email address.", "danger")
        return redirect(url_for("auth.login"))

    user = auth_service.login_user_by_email(email, name=name, provider=provider)
    login_user(user)
    flash(f"Signed in as {user.email}.", "success")
    return redirect(_safe_next())


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
