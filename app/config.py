
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
DEVELOPMENT_SECRET_KEY = "development-secret-change-before-deployment"
DEVELOPMENT_JWT_SECRET_KEY = "development-jwt-secret-change-before-deployment"
DEFAULT_DATABASE_URL = f"sqlite:///{BASE_DIR / 'instance' / 'devsecops.db'}"


def _get_app_env():
    return (
        os.getenv("APP_ENV", "development").strip().lower()
        or "development"
    )


class Config:
    APP_ENV = _get_app_env()
    SECRET_KEY = os.getenv("SECRET_KEY", DEVELOPMENT_SECRET_KEY)

    JWT_SECRET_KEY = os.getenv(
        "JWT_SECRET_KEY",
        DEVELOPMENT_JWT_SECRET_KEY
    )

    JWT_ACCESS_TOKEN_EXPIRES = timedelta(minutes=30)

    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        DEFAULT_DATABASE_URL
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    JSON_SORT_KEYS = False


def _is_production_secret(value, development_default):
    if not isinstance(value, str):
        return False

    secret = value.strip()
    if (
        len(secret) < 32
        or secret.lower() == development_default.strip().lower()
        or len(set(secret)) < 8
    ):
        return False

    return not secret.lower().startswith((
        "change-",
        "replace-",
        "your-",
        "example-",
        "placeholder",
        "secret-",
        "password"
    ))


def _is_production_database_url(value):
    if not isinstance(value, str) or not value.strip():
        return False

    try:
        url = make_url(value.strip())
    except (ArgumentError, TypeError, ValueError):
        return False

    return (
        url.drivername.lower() in {"postgresql", "postgresql+psycopg"}
        and isinstance(url.database, str)
        and bool(url.database.strip())
    )


def validate_production_config(config):
    app_env = config.get("APP_ENV", "development")
    if (
        not isinstance(app_env, str)
        or app_env.strip().lower() != "production"
    ):
        return

    invalid_settings = []
    secret_key = config.get("SECRET_KEY")
    jwt_secret_key = config.get("JWT_SECRET_KEY")
    if not _is_production_secret(
        secret_key, DEVELOPMENT_SECRET_KEY
    ):
        invalid_settings.append("SECRET_KEY")
    if not _is_production_secret(
        jwt_secret_key, DEVELOPMENT_JWT_SECRET_KEY
    ):
        invalid_settings.append("JWT_SECRET_KEY")
    elif (
        isinstance(secret_key, str)
        and isinstance(jwt_secret_key, str)
        and jwt_secret_key.strip() == secret_key.strip()
    ):
        invalid_settings.append("JWT_SECRET_KEY")

    database_url = config.get("SQLALCHEMY_DATABASE_URI")
    if not _is_production_database_url(database_url):
        invalid_settings.append("DATABASE_URL")

    if invalid_settings:
        settings = ", ".join(invalid_settings)
        raise RuntimeError(
            "Invalid production configuration. Provide non-placeholder "
            f"environment values for: {settings}."
        )
