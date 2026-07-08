"""Auth and authorization tests (requires PostgreSQL)."""
from app.models.user import User


def test_dev_login_creates_user(client, app):
    resp = client.post("/login/dev", data={"email": "New.User@District.org"},
                       follow_redirects=True)
    assert resp.status_code == 200
    with app.app_context():
        user = User.query.filter_by(email="new.user@district.org").first()
        assert user is not None
        assert user.role == "member"


def test_admin_email_gets_admin_role(client, app):
    app.config["ADMIN_EMAILS"] = ["boss@district.org"]
    client.post("/login/dev", data={"email": "boss@district.org"})
    with app.app_context():
        user = User.query.filter_by(email="boss@district.org").first()
        assert user.is_admin


def test_member_cannot_access_admin(member_client):
    resp = member_client.get("/admin/audit")
    assert resp.status_code == 403


def test_admin_can_access_audit(client, app):
    app.config["ADMIN_EMAILS"] = ["boss@district.org"]
    client.post("/login/dev", data={"email": "boss@district.org"})
    resp = client.get("/admin/audit")
    assert resp.status_code == 200


def test_logout(member_client):
    resp = member_client.post("/logout", follow_redirects=True)
    assert resp.status_code == 200
    # After logout, protected pages redirect to login.
    resp = member_client.get("/", follow_redirects=False)
    assert resp.status_code == 302
