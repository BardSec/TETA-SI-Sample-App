"""Application configuration.

All configuration is environment-driven (12-factor). Never hardcode secrets.
See .env.example for the full list of supported variables.
"""
import os


def _split_emails(raw: str) -> list[str]:
    return [e.strip().lower() for e in (raw or "").split(",") if e.strip()]


class Config:
    # --- Core Flask ---
    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-only-change-me")
    PREFERRED_URL_SCHEME = os.environ.get("PREFERRED_URL_SCHEME", "https")

    # Public base URL used when building shareable links (e.g. https://secrets.district.org).
    # Falls back to the request host if unset.
    PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL")

    # --- Database ---
    # Example: postgresql+psycopg://teta:teta@db:5432/teta
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "postgresql+psycopg://teta:teta@localhost:5432/teta"
    )
    SQLALCHEMY_ENGINE_OPTIONS = {"pool_pre_ping": True}

    # --- Sessions (server-side via Flask-Session) ---
    SESSION_TYPE = os.environ.get("SESSION_TYPE", "filesystem")
    SESSION_FILE_DIR = os.environ.get("SESSION_FILE_DIR", "/tmp/teta-sessions")
    SESSION_PERMANENT = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Only send cookies over HTTPS in production. Toggle off for local http dev.
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"

    # --- CSRF ---
    WTF_CSRF_TIME_LIMIT = None  # tie CSRF token lifetime to the session

    # --- Authorization ---
    # First user matching one of these emails is granted the admin role on first login.
    ADMIN_EMAILS = _split_emails(os.environ.get("ADMIN_EMAILS", ""))

    # --- Secret handling ---
    MAX_SECRET_LENGTH = int(os.environ.get("MAX_SECRET_LENGTH", "10000"))
    # Allowed time-to-live options (seconds) offered in the UI.
    TTL_OPTIONS = {
        "5 minutes": 300,
        "1 hour": 3600,
        "1 day": 86400,
        "3 days": 259200,
        "7 days": 604800,
    }
    DEFAULT_TTL_SECONDS = int(os.environ.get("DEFAULT_TTL_SECONDS", "86400"))
    MAX_TTL_SECONDS = int(os.environ.get("MAX_TTL_SECONDS", "604800"))

    # --- SSO (optional; dev login is used when these are unset) ---
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")

    MICROSOFT_CLIENT_ID = os.environ.get("MICROSOFT_CLIENT_ID")
    MICROSOFT_CLIENT_SECRET = os.environ.get("MICROSOFT_CLIENT_SECRET")
    MICROSOFT_TENANT_ID = os.environ.get("MICROSOFT_TENANT_ID", "common")

    @property
    def google_sso_enabled(self) -> bool:
        return bool(self.GOOGLE_CLIENT_ID and self.GOOGLE_CLIENT_SECRET)

    @property
    def microsoft_sso_enabled(self) -> bool:
        return bool(self.MICROSOFT_CLIENT_ID and self.MICROSOFT_CLIENT_SECRET)


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "TEST_DATABASE_URL", "postgresql+psycopg://teta:teta@localhost:5432/teta_test"
    )
    SESSION_COOKIE_SECURE = False
