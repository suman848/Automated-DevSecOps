
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
DEVELOPMENT_SECRET_KEY = "development-secret-change-before-deployment"
DEVELOPMENT_JWT_SECRET_KEY = "development-jwt-secret-change-before-deployment"
DEFAULT_DATABASE_URL = f"sqlite:///{BASE_DIR / 'instance' / 'devsecops.db'}"


class Config:
    APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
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
    if len(secret) < 32 or secret == development_default:
        return False

    return not secret.lower().startswith(("change-", "replace-", "your-"))


def validate_production_config(config):
    if str(config.get("APP_ENV", "development")).strip().lower() != "production":
        return

    invalid_settings = []
    if not _is_production_secret(
        config.get("SECRET_KEY"), DEVELOPMENT_SECRET_KEY
    ):
        invalid_settings.append("SECRET_KEY")
    if not _is_production_secret(
        config.get("JWT_SECRET_KEY"), DEVELOPMENT_JWT_SECRET_KEY
    ):
        invalid_settings.append("JWT_SECRET_KEY")
    elif config.get("JWT_SECRET_KEY") == config.get("SECRET_KEY"):
        invalid_settings.append("JWT_SECRET_KEY")

    database_url = config.get("SQLALCHEMY_DATABASE_URI")
    if (
        not isinstance(database_url, str)
        or not database_url.strip()
        or database_url == DEFAULT_DATABASE_URL
    ):
        invalid_settings.append("DATABASE_URL")

    if invalid_settings:
        settings = ", ".join(invalid_settings)
        raise RuntimeError(
            "Invalid production configuration. Provide non-placeholder "
            f"environment values for: {settings}."
        )
