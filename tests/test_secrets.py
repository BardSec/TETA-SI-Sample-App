"""Integration tests for the secret lifecycle (requires PostgreSQL)."""
import pytest

from app.models.secret import Secret
from app.services import secret_service


def _create(app, **overrides):
    params = dict(
        plaintext="my-password",
        creator_email="member@district.org",
        ttl_seconds=3600,
        max_views=1,
    )
    params.update(overrides)
    with app.app_context():
        return secret_service.create_secret(**params)


def test_create_and_reveal(app):
    secret, link_key = _create(app)
    with app.app_context():
        plaintext = secret_service.reveal_secret(secret_id=secret.id, link_key=link_key)
    assert plaintext == "my-password"


def test_burn_after_single_view(app):
    secret, link_key = _create(app, max_views=1)
    with app.app_context():
        secret_service.reveal_secret(secret_id=secret.id, link_key=link_key)
        # Second reveal should fail — secret is burned and deleted.
        with pytest.raises(secret_service.SecretNotAvailable):
            secret_service.reveal_secret(secret_id=secret.id, link_key=link_key)
        assert secret_service.get_secret(secret.id) is None


def test_multi_view_limit(app):
    secret, link_key = _create(app, max_views=3)
    with app.app_context():
        for _ in range(3):
            assert secret_service.reveal_secret(secret_id=secret.id, link_key=link_key) == "my-password"
        with pytest.raises(secret_service.SecretNotAvailable):
            secret_service.reveal_secret(secret_id=secret.id, link_key=link_key)


def test_wrong_key_rejected(app):
    secret, _ = _create(app)
    with app.app_context():
        with pytest.raises(secret_service.SecretDecryptionFailed):
            secret_service.reveal_secret(secret_id=secret.id, link_key="not-the-key")
        # A failed attempt must NOT consume a view or burn the secret.
        assert secret_service.get_secret(secret.id) is not None


def test_expired_secret_unavailable(app):
    secret, link_key = _create(app, ttl_seconds=1)
    with app.app_context():
        s = secret_service.get_secret(secret.id)
        from datetime import datetime, timedelta, timezone
        s.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
        from app.extensions import db
        db.session.commit()
        with pytest.raises(secret_service.SecretNotAvailable):
            secret_service.reveal_secret(secret_id=secret.id, link_key=link_key)


def test_ciphertext_not_plaintext(app):
    secret, _ = _create(app, plaintext="verysecret")
    with app.app_context():
        stored = secret_service.get_secret(secret.id)
        assert b"verysecret" not in stored.ciphertext


def test_reveal_via_http(member_client, app):
    """The GET view never burns; the POST reveal does."""
    secret, link_key = _create(app, max_views=1)

    # GET the landing page — must not consume the secret.
    resp = member_client.get(f"/s/{secret.id}")
    assert resp.status_code == 200
    with app.app_context():
        assert secret_service.get_secret(secret.id) is not None

    # POST reveal with the key in the body.
    resp = member_client.post(f"/s/{secret.id}/reveal", json={"key": link_key})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["secret"] == "my-password"
    assert data["burned"] is True

    # A second reveal is gone.
    resp = member_client.post(f"/s/{secret.id}/reveal", json={"key": link_key})
    assert resp.status_code == 404


def test_create_requires_login(client):
    resp = client.get("/create")
    # Redirect to login (302) rather than serving the form.
    assert resp.status_code in (302, 401)
