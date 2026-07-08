"""Authlib OAuth client registration.

SSO providers are registered only when their credentials are configured. When
neither is set, the app falls back to a dev login form (email only, no password)
so the tool is fully usable out of the box for local development and demos.
"""
from authlib.integrations.flask_client import OAuth

oauth = OAuth()


def init_oauth(app) -> None:
    oauth.init_app(app)

    if app.config.get("GOOGLE_CLIENT_ID"):
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )

    if app.config.get("MICROSOFT_CLIENT_ID"):
        tenant = app.config.get("MICROSOFT_TENANT_ID", "common")
        oauth.register(
            name="microsoft",
            client_id=app.config["MICROSOFT_CLIENT_ID"],
            client_secret=app.config["MICROSOFT_CLIENT_SECRET"],
            server_metadata_url=(
                f"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration"
            ),
            client_kwargs={"scope": "openid email profile"},
        )
