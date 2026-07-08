"""Application factory for the TETA SI Sample App (secure secret sharing)."""
import os

import click
from flask import Flask, render_template
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import Config
from app.extensions import csrf, db, login_manager, migrate, server_session


def create_app(config_object: type | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object or Config)

    # Trust one layer of reverse proxy (Cloudflare Tunnel / nginx) for scheme,
    # host, and client IP. The app never terminates TLS itself.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

    _init_extensions(app)
    _register_blueprints(app)
    _register_error_handlers(app)
    _register_context(app)
    _register_cli(app)
    return app


def _init_extensions(app: Flask) -> None:
    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    server_session.init_app(app)
    login_manager.init_app(app)

    # OAuth clients (registered only if their credentials are configured).
    from app.oauth import init_oauth

    init_oauth(app)

    from app.models.user import User

    @login_manager.user_loader
    def load_user(user_id: str):
        return db.session.get(User, int(user_id))


def _register_blueprints(app: Flask) -> None:
    from app.blueprints.admin import bp as admin_bp
    from app.blueprints.auth import bp as auth_bp
    from app.blueprints.main import bp as main_bp
    from app.blueprints.secrets import bp as secrets_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(secrets_bp)
    app.register_blueprint(admin_bp)


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(401)
    def unauthorized(_e):
        return render_template("errors/error.html", code=401,
                               message="Please sign in to continue."), 401

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("errors/error.html", code=403,
                               message="You don't have access to that."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("errors/error.html", code=404,
                               message="Page not found."), 404

    @app.errorhandler(500)
    def server_error(_e):
        return render_template("errors/error.html", code=500,
                               message="Something went wrong."), 500


def _register_context(app: Flask) -> None:
    @app.context_processor
    def inject_globals():
        return {"app_name": "TETA SI Secret Share"}


def _register_cli(app: Flask) -> None:
    @app.cli.command("purge-expired")
    def purge_expired():
        """Delete expired secrets (run on a schedule)."""
        from app.services import secret_service

        count = secret_service.purge_expired()
        click.echo(f"Purged {count} expired secret(s).")

    @app.cli.command("create-admin")
    @click.argument("email")
    def create_admin(email: str):
        """Promote (or create) EMAIL as an admin user."""
        from app.services import auth_service

        user = auth_service.login_user_by_email(email, provider="cli")
        from app.models.user import ROLE_ADMIN

        user.role = ROLE_ADMIN
        db.session.commit()
        click.echo(f"{email} is now an admin.")
