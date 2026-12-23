from pathlib import Path

import pytest

from app import create_app
from app import config as config_module
from app.config import (
    DEFAULT_DATABASE_URL,
    DEVELOPMENT_JWT_SECRET_KEY,
    DEVELOPMENT_SECRET_KEY,
    validate_production_config,
)


def _production_config(**overrides):
    values = {
        "APP_ENV": "production",
        "SECRET_KEY": "prod-secret-Alpha9!Bravo8#Charlie7$Delta6",
        "JWT_SECRET_KEY": "jwt-secret-Echo5%Foxtrot4^Golf3&Hotel2*",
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
        ("SECRET_KEY", "s" * 48),
        ("SECRET_KEY", "example-a-long-placeholder-value-not-a-secret"),
        ("SECRET_KEY", None),
        ("JWT_SECRET_KEY", None)
    ]
)
def test_production_rejects_missing_or_insecure_signing_keys(setting, value):
    with pytest.raises(RuntimeError, match="Invalid production configuration"):
        create_app(_production_config(**{setting: value}))


def test_production_rejects_absent_signing_keys():
    with pytest.raises(RuntimeError) as error:
        validate_production_config({
            "APP_ENV": "production",
            "SQLALCHEMY_DATABASE_URI": "postgresql://localhost/devsecops"
        })

    assert "SECRET_KEY" in str(error.value)
    assert "JWT_SECRET_KEY" in str(error.value)


@pytest.mark.parametrize(
    "database_url",
    [
        DEFAULT_DATABASE_URL,
        "sqlite:///production.db",
        "mysql://db.example/devsecops",
        "postgresql://localhost",
        "postgresql+unknown://db.example/devsecops",
        "not a database URL",
        "",
        None
    ]
)
def test_production_rejects_invalid_database_urls(database_url):
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        create_app(_production_config(
            SQLALCHEMY_DATABASE_URI=database_url
        ))


def test_production_rejects_signing_keys_equal_after_trimming():
    duplicate = "Same-Production-Key-9!Alpha8#Bravo7$Charlie6"
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_app(_production_config(
            SECRET_KEY=duplicate,
            JWT_SECRET_KEY=f" {duplicate} "
        ))


def test_production_accepts_environment_configured_values():
    application = create_app(_production_config())

    assert application.config["APP_ENV"] == "production"
    assert application.config["SQLALCHEMY_DATABASE_URI"] == (
        "postgresql://localhost/devsecops"
    )


def test_production_accepts_explicit_psycopg_driver_url():
    application = create_app(_production_config(
        SQLALCHEMY_DATABASE_URI=(
            "postgresql+psycopg://db.example/devsecops"
        )
    ))

    assert application.config["SQLALCHEMY_DATABASE_URI"].startswith(
        "postgresql+psycopg://"
    )


@pytest.mark.parametrize(
    ("environment", "expected"),
    [
        (None, "development"),
        ("", "development"),
        ("   ", "development"),
        ("  PRODUCTION ", "production")
    ]
)
def test_app_env_is_normalized_and_defaults_to_development(
    monkeypatch, environment, expected
):
    if environment is None:
        monkeypatch.delenv("APP_ENV", raising=False)
    else:
        monkeypatch.setenv("APP_ENV", environment)

    assert config_module._get_app_env() == expected


def test_development_configuration_keeps_insecure_local_defaults():
    validate_production_config({
        "APP_ENV": "development",
        "SECRET_KEY": DEVELOPMENT_SECRET_KEY,
        "JWT_SECRET_KEY": DEVELOPMENT_JWT_SECRET_KEY,
        "SQLALCHEMY_DATABASE_URI": DEFAULT_DATABASE_URL
    })


def test_production_errors_do_not_expose_secret_or_database_url():
    secret = "Distinct-Production-Key-9!Alpha8#Bravo7$Charlie6"
    database_url = "sqlite:///do-not-print-this-database-value"
    with pytest.raises(RuntimeError) as error:
        create_app(_production_config(
            SECRET_KEY=secret,
            JWT_SECRET_KEY=secret,
            SQLALCHEMY_DATABASE_URI=database_url
        ))

    message = str(error.value)
    assert secret not in message
    assert database_url not in message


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
