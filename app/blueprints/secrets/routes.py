"""Create / view / reveal secrets.

Creating requires authentication (team members). Viewing and revealing are
intentionally public — the unguessable link *is* the access credential, so end
users and outside recipients can open a secret without an account.
"""
from urllib.parse import urljoin

from flask import (
    Blueprint,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required

from app.forms import CreateSecretForm
from app.services import secret_service

bp = Blueprint("secrets", __name__)


def _build_share_url(secret_id: str, link_key: str) -> str:
    """Assemble the full share URL with the link key in the fragment.

    The fragment (`#...`) is never transmitted to the server by browsers, so the
    key stays out of access logs and Referer headers.
    """
    base = current_app.config.get("PUBLIC_BASE_URL")
    path = url_for("secrets.view", secret_id=secret_id)
    if base:
        full = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
    else:
        full = url_for("secrets.view", secret_id=secret_id, _external=True)
    return f"{full}#{link_key}"


@bp.route("/create", methods=["GET", "POST"])
@login_required
def create():
    cfg = current_app.config
    form = CreateSecretForm()
    form.ttl.choices = [(v, k) for k, v in cfg["TTL_OPTIONS"].items()]
    if request.method == "GET":
        form.ttl.data = cfg["DEFAULT_TTL_SECONDS"]

    if form.validate_on_submit():
        max_views = None if form.unlimited_views.data else (form.max_views.data or 1)
        try:
            secret, link_key = secret_service.create_secret(
                plaintext=form.secret.data,
                creator_email=current_user.email,
                ttl_seconds=form.ttl.data,
                max_views=max_views,
                label=form.label.data,
                passphrase=form.passphrase.data or None,
            )
        except ValueError as exc:
            flash(str(exc), "danger")
            return render_template("secrets/create.html", form=form)

        share_url = _build_share_url(secret.id, link_key)
        return render_template(
            "secrets/created.html",
            secret=secret,
            share_url=share_url,
            has_passphrase=bool(form.passphrase.data),
        )

    return render_template("secrets/create.html", form=form)


@bp.route("/s/<secret_id>")
def view(secret_id: str):
    """Landing page for a share link.

    This GET never decrypts or burns anything — that only happens on the explicit
    POST to :func:`reveal`. This prevents link-preview crawlers (Outlook Safe
    Links, Slack unfurl, etc.) from silently consuming a one-time secret.
    """
    secret = secret_service.get_secret(secret_id)
    if secret is None or not secret.is_available:
        return render_template("secrets/gone.html"), 404
    return render_template(
        "secrets/view.html", secret=secret, has_passphrase=secret.has_passphrase
    )


@bp.route("/s/<secret_id>/reveal", methods=["POST"])
def reveal(secret_id: str):
    """Decrypt on demand. The link key arrives in the JSON body, not the URL."""
    data = request.get_json(silent=True) or {}
    link_key = (data.get("key") or "").strip()
    passphrase = data.get("passphrase") or None
    if not link_key:
        return jsonify({"error": "missing_key",
                        "message": "This link is missing its decryption key."}), 400

    actor = current_user.email if current_user.is_authenticated else None
    try:
        plaintext = secret_service.reveal_secret(
            secret_id=secret_id, link_key=link_key,
            passphrase=passphrase, actor_email=actor,
        )
    except secret_service.SecretNotAvailable:
        return jsonify({"error": "gone",
                        "message": "This secret is no longer available."}), 404
    except secret_service.SecretDecryptionFailed:
        return jsonify({"error": "decrypt_failed",
                        "message": "Incorrect passphrase or corrupted link."}), 403

    secret = secret_service.get_secret(secret_id)
    remaining = secret.views_remaining if secret else 0
    return jsonify({
        "secret": plaintext,
        "burned": secret is None,
        "views_remaining": remaining,
    })


@bp.route("/s/<secret_id>/delete", methods=["POST"])
@login_required
def delete(secret_id: str):
    secret = secret_service.get_secret(secret_id)
    if secret is None:
        flash("That secret no longer exists.", "info")
        return redirect(url_for("main.dashboard"))
    # Members may only delete their own; admins may delete any.
    if secret.created_by_email != current_user.email and not current_user.is_admin:
        flash("You can only delete your own secrets.", "danger")
        return redirect(url_for("main.dashboard"))
    secret_service.delete_secret(secret_id, actor_email=current_user.email)
    flash("Secret deleted.", "success")
    return redirect(url_for("main.dashboard"))
