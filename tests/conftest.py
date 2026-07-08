"""Pytest fixtures.

DB-backed tests require a PostgreSQL instance. Point TEST_DATABASE_URL at one
(the default matches docker-compose). Pure-crypto tests need no database and run
anywhere.
"""
import os

import pytest

from app import create_app
from app.config import TestConfig
from app.extensions import db as _db


@pytest.fixture(scope="session")
def app():
    application = create_app(TestConfig)
    with application.app_context():
        _db.create_all()
        yield application
        _db.session.remove()
        _db.drop_all()


@pytest.fixture()
def db(app):
    """Provide a clean database per test by truncating all tables."""
    yield _db
    _db.session.rollback()
    for table in reversed(_db.metadata.sorted_tables):
        _db.session.execute(table.delete())
    _db.session.commit()


@pytest.fixture()
def client(app, db):
    return app.test_client()


@pytest.fixture()
def member_client(client, app):
    """A test client already signed in as a regular member (dev login)."""
    with app.app_context():
        client.post("/login/dev", data={"email": "member@district.org", "name": "Member"})
    return client
