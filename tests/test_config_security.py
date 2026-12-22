from pathlib import Path

import pytest

from app import create_app
from app.config import (
    DEFAULT_DATABASE_URL,
    DEVELOPMENT_JWT_SECRET_KEY,
    DEVELOPMENT_SECRET_KEY,
)


def _production_config(**overrides):
    values = {
        "APP_ENV": "production",
        "SECRET_KEY": "s" * 48,
        "JWT_SECRET_KEY": "j" * 48,
        "SQLALCHEMY_DATABASE_URI": "postgresql://localhost/devsecops"
    }
    values.update(overrides)
    return type("ProductionConfig", (), values)


@pytest.mark.parametrize(
    "setting,value",
    [
        ("SECRET_KEY", DEVELOPMENT_SECRET_KEY),
        ("JWT_SECRET_KEY", DEVELOPMENT_JWT_SECRET_KEY),
        ("SECRET_KEY", "short-secret"),
        ("JWT_SECRET_KEY", "replace-this-with-a-secret-long-enough"),
        ("JWT_SECRET_KEY", "s" * 48),
        ("SECRET_KEY", None),
        ("JWT_SECRET_KEY", None)
    ]
)
def test_production_rejects_missing_or_insecure_signing_keys(setting, value):
    with pytest.raises(RuntimeError, match="Invalid production configuration"):
        create_app(_production_config(**{setting: value}))


def test_production_rejects_the_default_database_url():
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        create_app(_production_config(
            SQLALCHEMY_DATABASE_URI=DEFAULT_DATABASE_URL
        ))


def test_production_accepts_environment_configured_values():
    application = create_app(_production_config())

    assert application.config["APP_ENV"] == "production"
    assert application.config["SQLALCHEMY_DATABASE_URI"] == (
        "postgresql://localhost/devsecops"
    )


def test_env_example_contains_only_placeholder_values():
    env_example = Path(__file__).resolve().parents[1] / ".env.example"
    values = {
        key: value
        for line in env_example.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
        for key, value in [line.split("=", 1)]
    }

    assert set(values) == {
        "APP_ENV", "SECRET_KEY", "JWT_SECRET_KEY", "DATABASE_URL"
    }
    assert values["APP_ENV"] == "development"
    assert values["SECRET_KEY"].startswith("replace-with-")
    assert values["JWT_SECRET_KEY"].startswith("replace-with-")
    assert values["DATABASE_URL"].startswith("sqlite:///")
