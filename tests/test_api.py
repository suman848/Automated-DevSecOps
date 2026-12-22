def test_dashboard_requires_login(client):
    response = client.get("/api/dashboard/summary")

    assert response.status_code == 401


def test_viewer_cannot_create_scan(
    client, create_user, auth_headers
):
    create_user("viewer1", "viewer@example.com", role="viewer")
    headers = auth_headers("viewer1")

    response = client.post(
        "/api/scans/",
        headers=headers,
        json={
            "project_name": "DevSecOps Project",
            "scan_type": "SAST"
        }
    )

    assert response.status_code == 403


def test_analyst_can_create_scan(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    headers = auth_headers("analyst1")

    response = client.post(
        "/api/scans/",
        headers=headers,
        json={
            "project_name": "DevSecOps Project",
            "scan_type": "SAST"
        }
    )

    assert response.status_code == 201
    assert response.get_json()["scan"]["status"] == "pending"


def test_analyst_can_add_finding(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    headers = auth_headers("analyst1")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={
            "project_name": "DevSecOps Project",
            "scan_type": "SAST"
        }
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    status_response = client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    assert status_response.status_code == 200

    finding_response = client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers,
        json={
            "title": "Test SQL injection finding",
            "description": "Example test finding",
            "severity": "high",
            "category": "SAST",
            "tool_name": "Bandit"
        }
    )

    assert finding_response.status_code == 201
    assert finding_response.get_json()["finding"]["severity"] == "high"
    assert finding_response.get_json()["scan"]["total_findings"] == 1


def test_dashboard_summary(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    headers = auth_headers("analyst1")

    response = client.get(
        "/api/dashboard/summary",
        headers=headers
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["summary"]["total_scans"] == 0
    assert data["summary"]["total_findings"] == 0


def test_admin_can_view_all_users_scans(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    create_user("analyst2", "analyst2@example.com", role="analyst")
    admin_id = create_user("admin1", "admin@example.com", role="admin")

    analyst1_headers = auth_headers("analyst1")
    analyst2_headers = auth_headers("analyst2")
    admin_headers = auth_headers("admin1")

    client.post(
        "/api/scans/",
        headers=analyst1_headers,
        json={"project_name": "Project One", "scan_type": "SAST"}
    )

    client.post(
        "/api/scans/",
        headers=analyst2_headers,
        json={"project_name": "Project Two", "scan_type": "SCA"}
    )

    response = client.get(
        "/api/dashboard/summary",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.get_json()["summary"]["total_scans"] == 2


def test_analyst_can_view_own_findings_only(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    create_user("analyst2", "analyst2@example.com", role="analyst")

    headers1 = auth_headers("analyst1")
    headers2 = auth_headers("analyst2")

    scan_response = client.post(
        "/api/scans/",
        headers=headers1,
        json={"project_name": "Project One", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers1,
        json={"status": "running"}
    )

    client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers1,
        json={
            "title": "SQL Injection",
            "description": "Test security finding",
            "severity": "high",
            "category": "SAST"
        }
    )

    response = client.get(
        "/api/dashboard/findings",
        headers=headers2
    )

    assert response.status_code == 200
    assert response.get_json()["total_returned"] == 0


def test_dashboard_severity_distribution(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    headers = auth_headers("analyst1")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Security Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    for severity in ["critical", "high", "medium"]:
        response = client.post(
            f"/api/scans/{scan_id}/findings",
            headers=headers,
            json={
                "title": f"{severity.title()} Security Finding",
                "description": "Test finding",
                "severity": severity,
                "category": "SAST"
            }
        )
        assert response.status_code == 201

    response = client.get(
        "/api/dashboard/summary",
        headers=headers
    )

    assert response.status_code == 200

    distribution = response.get_json()["severity_distribution"]

    assert distribution["critical"] == 1
    assert distribution["high"] == 1
    assert distribution["medium"] == 1
    assert distribution["low"] == 0


def test_dashboard_findings_returns_findings(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    headers = auth_headers("analyst1")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Security Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers,
        json={
            "title": "Hardcoded Secret",
            "description": "A test security finding",
            "severity": "high",
            "category": "SAST"
        }
    )

    response = client.get(
        "/api/dashboard/findings",
        headers=headers
    )

    assert response.status_code == 200

    data = response.get_json()

    assert data["total_returned"] == 1
    assert data["findings"][0]["title"] == "Hardcoded Secret"


def test_invalid_scan_type_is_rejected(
    client, create_user, auth_headers
):
    create_user("analyst3", "analyst3@example.com", role="analyst")
    headers = auth_headers("analyst3")

    response = client.post(
        "/api/scans/",
        headers=headers,
        json={
            "project_name": "Security Project",
            "scan_type": "INVALID"
        }
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Invalid scan type."


def test_scan_creation_requires_project_name(
    client, create_user, auth_headers
):
    create_user("analyst4", "analyst4@example.com", role="analyst")
    headers = auth_headers("analyst4")

    response = client.post(
        "/api/scans/",
        headers=headers,
        json={"scan_type": "SAST"}
    )

    assert response.status_code == 400


def test_analyst_cannot_access_another_users_scan(
    client, create_user, auth_headers
):
    create_user("analyst5", "analyst5@example.com", role="analyst")
    create_user("analyst6", "analyst6@example.com", role="analyst")

    headers1 = auth_headers("analyst5")
    headers2 = auth_headers("analyst6")

    scan_response = client.post(
        "/api/scans/",
        headers=headers1,
        json={
            "project_name": "Private Project",
            "scan_type": "SAST"
        }
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    response = client.get(
        f"/api/scans/{scan_id}",
        headers=headers2
    )

    assert response.status_code == 404


def test_admin_can_access_another_users_scan(
    client, create_user, auth_headers
):
    create_user("analyst7", "analyst7@example.com", role="analyst")
    create_user("admin2", "admin2@example.com", role="admin")

    analyst_headers = auth_headers("analyst7")
    admin_headers = auth_headers("admin2")

    scan_response = client.post(
        "/api/scans/",
        headers=analyst_headers,
        json={
            "project_name": "Admin Access Project",
            "scan_type": "SAST"
        }
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    response = client.get(
        f"/api/scans/{scan_id}",
        headers=admin_headers
    )

    assert response.status_code == 200
    assert response.get_json()["scan"]["project_name"] == "Admin Access Project"


def test_invalid_finding_severity_is_rejected(
    client, create_user, auth_headers
):
    create_user("analyst8", "analyst8@example.com", role="analyst")
    headers = auth_headers("analyst8")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    response = client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers,
        json={
            "title": "Invalid Finding",
            "severity": "urgent"
        }
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Invalid severity."


def test_invalid_line_number_is_rejected(
    client, create_user, auth_headers
):
    create_user("analyst9", "analyst9@example.com", role="analyst")
    headers = auth_headers("analyst9")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    response = client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers,
        json={
            "title": "Invalid Line",
            "severity": "high",
            "line_number": 0
        }
    )

    assert response.status_code == 400
    assert "positive integer" in response.get_json()["error"]


def test_findings_cannot_be_added_to_completed_scan(
    client, create_user, auth_headers
):
    create_user("analyst10", "analyst10@example.com", role="analyst")
    headers = auth_headers("analyst10")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Completed Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    status_response = client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "completed"}
    )

    assert status_response.status_code == 200

    response = client.post(
        f"/api/scans/{scan_id}/findings",
        headers=headers,
        json={
            "title": "Late Finding",
            "severity": "high"
        }
    )

    assert response.status_code == 409


def test_scan_cannot_be_updated_after_completion(
    client, create_user, auth_headers
):
    create_user("analyst11", "analyst11@example.com", role="analyst")
    headers = auth_headers("analyst11")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Completed Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "completed"}
    )

    response = client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "running"}
    )

    assert response.status_code == 409


def test_invalid_scan_status_is_rejected(
    client, create_user, auth_headers
):
    create_user("analyst12", "analyst12@example.com", role="analyst")
    headers = auth_headers("analyst12")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    response = client.patch(
        f"/api/scans/{scan_id}/status",
        headers=headers,
        json={"status": "unknown"}
    )

    assert response.status_code == 400
    assert response.get_json()["error"] == "Invalid status."


def test_scan_list_only_shows_own_scans(
    client, create_user, auth_headers
):
    create_user("analyst13", "analyst13@example.com", role="analyst")
    create_user("analyst14", "analyst14@example.com", role="analyst")

    headers1 = auth_headers("analyst13")
    headers2 = auth_headers("analyst14")

    client.post(
        "/api/scans/",
        headers=headers1,
        json={"project_name": "Project One", "scan_type": "SAST"}
    )

    client.post(
        "/api/scans/",
        headers=headers2,
        json={"project_name": "Project Two", "scan_type": "SCA"}
    )

    response = client.get(
        "/api/scans/",
        headers=headers1
    )

    assert response.status_code == 200
    assert response.get_json()["total_scans"] == 1
    assert response.get_json()["scans"][0]["project_name"] == "Project One"
