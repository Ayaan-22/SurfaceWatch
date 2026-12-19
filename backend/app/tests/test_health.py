from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app import main


def test_liveness_does_not_depend_on_database() -> None:
    with TestClient(main.app) as client:
        assert client.get("/health/live").status_code == 200


def test_readiness_checks_database(monkeypatch) -> None:
    monkeypatch.setattr(main, "database_is_ready", lambda: True)
    with TestClient(main.app) as client:
        response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["check"] == "ready"


def test_readiness_returns_503_when_database_is_down(monkeypatch) -> None:
    def unavailable():
        raise OperationalError("SELECT 1", {}, RuntimeError("connection refused"))

    monkeypatch.setattr(main, "database_is_ready", unavailable)
    with TestClient(main.app) as client:
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"] == "Database is temporarily unavailable."
