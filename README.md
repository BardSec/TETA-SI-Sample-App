# TETA SI Sample App — Secure Secret Sharing

A small, self-hosted tool for K-12 technology teams to **share passwords and other
sensitive, short-lived text securely** — instead of pasting them in clear text into
help-desk tickets, email, or chat.

A team member pastes a secret, gets a one-time link, and sends it to a colleague or
end user. The recipient opens the link, reveals the secret once, and it is destroyed.
No secret ever lives in a ticket, an inbox, or a log.

> Built as a reference/sample application: single-tenant Flask, PostgreSQL, and Docker
> Compose, following common secure "one-time secret" patterns (à la PrivateBin / Yopass).

---

## Why it's secure

- **Encrypted at rest with AES-256-GCM.** Each secret is encrypted with a key derived
  (scrypt) from a high-entropy *link key*.
- **The key is never stored on the server.** The link key travels in the URL
  **fragment** (`/s/<id>#<key>`). Browsers never send fragments to the server, so it
  stays out of access logs, Referer headers, and the database. A database dump alone
  therefore cannot decrypt any secret.
- **Burn after reading.** Secrets have a configurable maximum view count (default 1)
  and are deleted the moment the budget is spent.
- **Time expiry.** Every secret has a TTL (5 minutes to 7 days) and is purged when it
  lapses, even if never opened.
- **Reveal is an explicit action.** Decryption happens only on a deliberate POST, so
  link-preview crawlers (Outlook Safe Links, Slack/Teams unfurl) can't silently burn a
  one-time secret just by fetching the URL.
- **Optional passphrase.** Adds a second factor you share out-of-band; mixed into key
  derivation so a leaked link is still useless without it.
- **Metadata-only audit log.** Records who created/viewed what and when — never the
  plaintext or the key — for accountability without exposure.
- **Authenticated senders, credential-based recipients.** Creating requires sign-in
  (SSO or dev login); opening only requires the unguessable link, so end users don't
  need accounts.

---

## Stack

| Layer | Choice |
|-------|--------|
| Web | Flask 3 (application factory + blueprints) |
| Data | PostgreSQL 16 + SQLAlchemy 2 + Alembic (Flask-Migrate) |
| Auth | Flask-Login; Microsoft Entra ID / Google Workspace SSO via Authlib; email-only dev fallback |
| UI | Jinja2 + Bootstrap 5 |
| Crypto | `cryptography` (AES-256-GCM, scrypt KDF) |
| Serving | Gunicorn behind a reverse proxy (ProxyFix) |
| Packaging | Docker + Docker Compose |

Architecture: thin routes → service layer (`app/services/`) → models. Business rules
(expiry, view limits, burning, auditing) live entirely in the service layer.

---

## Quick start (Docker)

```bash
cp .env.example .env
# Edit .env — at minimum set SECRET_KEY and ADMIN_EMAILS.
python -c "import secrets; print(secrets.token_urlsafe(48))"   # value for SECRET_KEY

docker compose up --build
```

Then open <http://localhost:8080>. Migrations run automatically on startup.

With no SSO configured, the app uses an **email-only dev login**. The first person to
sign in with an email listed in `ADMIN_EMAILS` becomes an admin.

### Development mode (hot reload)

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

---

## Running locally without Docker

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Requires a local PostgreSQL; set the connection string:
export DATABASE_URL="postgresql+psycopg://teta:teta@localhost:5432/teta"
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export SESSION_COOKIE_SECURE=false

flask --app wsgi db upgrade
flask --app wsgi run --debug
```

---

## Configuration

All configuration is via environment variables — see **`.env.example`** for the full,
documented list. Key ones:

| Variable | Required | Description |
|----------|----------|-------------|
| `SECRET_KEY` | ✅ | Signs sessions/CSRF. Use a long random value. |
| `DATABASE_URL` | ✅ (auto in compose) | `postgresql+psycopg://…` connection string. |
| `ADMIN_EMAILS` | recommended | Comma-separated emails auto-granted admin on login. |
| `PUBLIC_BASE_URL` | prod | Public hostname used to build share links. |
| `SESSION_COOKIE_SECURE` | | `true` in prod (HTTPS), `false` for local http. |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | optional | Enable Google Workspace SSO. |
| `MICROSOFT_CLIENT_ID` / `MICROSOFT_CLIENT_SECRET` / `MICROSOFT_TENANT_ID` | optional | Enable Entra ID SSO. |

### SSO redirect URIs

Register these callback URLs with your identity provider:

- Google: `https://<your-host>/auth/google/callback`
- Microsoft: `https://<your-host>/auth/microsoft/callback`

---

## Deployment notes

- Runs behind a reverse proxy (e.g. Cloudflare Tunnel); the app never terminates TLS.
  `ProxyFix` trusts one proxy hop for scheme/host/client-IP.
- Set `PUBLIC_BASE_URL` and `SESSION_COOKIE_SECURE=true` in production.
- Schedule cleanup of expired-but-unopened secrets (reveal-time cleanup handles the
  rest):
  ```bash
  docker compose exec app flask --app wsgi purge-expired
  ```
- Promote an admin from the CLI:
  ```bash
  docker compose exec app flask --app wsgi create-admin someone@district.org
  ```

---

## Database migrations

Schema changes go through Alembic (never hand-edit the DB):

```bash
flask --app wsgi db migrate -m "describe change"
flask --app wsgi db upgrade
```

---

## Tests

```bash
pip install pytest
# Crypto unit tests need no database:
pytest tests/test_crypto.py
# Full suite needs PostgreSQL:
export TEST_DATABASE_URL="postgresql+psycopg://teta:teta@localhost:5432/teta_test"
pytest
```

---

## Project layout

```
app/
  __init__.py            # application factory
  config.py              # env-driven config
  extensions.py          # db, login, csrf, session, migrate
  oauth.py               # Authlib SSO client registration
  decorators.py          # @role_required / @admin_required
  forms.py               # WTForms
  models/                # User, Secret, AuditLog
  services/              # crypto, secret_service, audit_service, auth_service
  blueprints/            # auth, main, secrets, admin
  templates/ , static/
migrations/              # Alembic
tests/
Dockerfile , docker-compose.yml , docker-compose.dev.yml , entrypoint.sh
```

---

## Security disclaimer

This is a reference implementation. Review, pen-test, and harden it (rate limiting,
CSP headers, backups, key rotation, monitoring) before relying on it for production
secret sharing. Contents are only as safe as the reverse proxy, host, and database
you run it on.
