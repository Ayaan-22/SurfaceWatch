import pytest

from app.config import get_settings


@pytest.mark.parametrize("placeholder", ["change-me-in-production", "replace-with-at-least-32-random-characters"])
def test_production_settings_reject_placeholder_secrets(monkeypatch, placeholder) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DEBUG", "false")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://surfacewatch:pw@db:5432/surfacewatch")
    monkeypatch.setenv("SECRET_KEY", placeholder)
    monkeypatch.setenv("CORS_ORIGINS", '["https://surfacewatch.example"]')
    try:
        with pytest.raises(RuntimeError, match="SECRET_KEY"):
            get_settings()
    finally:
        get_settings.cache_clear()


def test_production_bootstrap_rejects_demo_seed_before_database_access(monkeypatch) -> None:
    from app import bootstrap
    from app.config import Settings

    monkeypatch.setattr(bootstrap, "get_settings", lambda: Settings(environment="production"))
    with pytest.raises(SystemExit, match="Demo seeding"):
        bootstrap.main()
