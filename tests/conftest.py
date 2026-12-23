import pytest

from app import create_app
from app.extensions import db
from app.models import Scan, User


class TestConfig:
    TESTING = True
    SECRET_KEY = "test-secret-key-for-devsecops-testing-2026"
    JWT_SECRET_KEY = "test-jwt-secret-key-for-devsecops-testing-2026"
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_TRACK_MODIFICATIONS = False


@pytest.fixture()
def app():
    application = create_app(TestConfig)

    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def create_user(app):
    def _create_user(username, email, password="TestPass123!", role="viewer"):
        with app.app_context():
            user = User(
                username=username,
                email=email,
                role=role
            )
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            return user.id

    return _create_user


@pytest.fixture()
def auth_headers(client):
    def _auth_headers(username, password="TestPass123!"):
        response = client.post(
            "/api/auth/login",
            json={
                "username": username,
                "password": password
            }
        )

        assert response.status_code == 200
        token = response.get_json()["access_token"]

        return {"Authorization": f"Bearer {token}"}

    return _auth_headers


@pytest.fixture()
def mark_scan_running(app):
    def _mark_scan_running(scan_id):
        with app.app_context():
            scan = db.session.get(Scan, scan_id)
            scan.status = "running"
            db.session.commit()

    return _mark_scan_running