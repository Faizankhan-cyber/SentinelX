"""Pytest fixtures providing isolated SQLite test databases and authenticated clients."""

from collections.abc import Generator
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker
from app.database import create_db_engine, get_db, init_db
from app.main import create_app


@pytest.fixture()
def test_session_factory(tmp_path: Path):
    """Create a fresh SQLite engine and sessionmaker per test."""
    db_file = tmp_path / "test_sentinelx.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    factory = sessionmaker(
        bind=test_engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
        class_=Session,
    )
    yield test_engine, factory
    test_engine.dispose()


@pytest.fixture()
def client(monkeypatch, test_session_factory) -> Generator[TestClient, None, None]:
    """Yield a TestClient wired to an isolated auto-seeded SQLite database."""
    test_engine, factory = test_session_factory

    monkeypatch.setattr("app.main.init_db", lambda: init_db(test_engine))
    monkeypatch.setattr("app.main.SessionLocal", factory)

    test_app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        db = factory()
        try:
            yield db
        finally:
            db.close()

    test_app.dependency_overrides[get_db] = _override_get_db

    with TestClient(test_app) as test_client:
        yield test_client


@pytest.fixture()
def db_session(client: TestClient, test_session_factory) -> Generator[Session, None, None]:
    """Provide direct read/write DB session against the initialized test database."""
    _engine, factory = test_session_factory
    session = factory()
    try:
        yield session
    finally:
        session.close()


def _auth_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert response.status_code == 200, response.text
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def admin_headers(client: TestClient) -> dict[str, str]:
    """Authorization headers for the seeded admin user."""
    return _auth_headers(client, "admin@sentinelx.io", "admin123")


@pytest.fixture()
def analyst_headers(client: TestClient) -> dict[str, str]:
    """Authorization headers for the seeded analyst user."""
    return _auth_headers(client, "analyst@sentinelx.io", "analyst123")


@pytest.fixture()
def viewer_headers(client: TestClient) -> dict[str, str]:
    """Authorization headers for the seeded viewer user."""
    return _auth_headers(client, "viewer@sentinelx.io", "viewer123")
