def test_user_registration(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "suman",
            "email": "suman@example.com",
            "password": "SecurePass123!",
            "role": "admin"
        }
    )

    assert response.status_code == 201

    data = response.get_json()

    assert data["message"] == "Registration successful."
    assert data["user"]["username"] == "suman"
    assert data["user"]["role"] == "viewer"


def test_registration_rejects_short_password(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "suman",
            "email": "suman@example.com",
            "password": "123"
        }
    )

    assert response.status_code == 400


def test_user_login(client, create_user):
    create_user("suman", "suman@example.com")

    response = client.post(
        "/api/auth/login",
        json={
            "username": "suman",
            "password": "TestPass123!"
        }
    )

    assert response.status_code == 200
    assert "access_token" in response.get_json()


def test_login_rejects_wrong_password(client, create_user):
    create_user("suman", "suman@example.com")

    response = client.post(
        "/api/auth/login",
        json={
            "username": "suman",
            "password": "WrongPassword123!"
        }
    )

    assert response.status_code == 401


def test_profile_requires_authentication(client, create_user):
    create_user("suman", "suman@example.com")

    response = client.get("/api/auth/me")

    assert response.status_code == 401


def test_authenticated_user_can_view_profile(
    client, create_user, auth_headers
):
    create_user("suman", "suman@example.com")
    headers = auth_headers("suman")

    response = client.get(
        "/api/auth/me",
        headers=headers
    )

    assert response.status_code == 200
    assert response.get_json()["user"]["username"] == "suman"