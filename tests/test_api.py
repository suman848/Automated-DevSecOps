import json

import pytest

from app.extensions import db
from app.models import AuditLog, Finding, Scan
from app.routes import dashboard as dashboard_routes


@pytest.mark.parametrize(
    ("role", "scan_type"),
    [
        ("analyst", "SAST"),
        ("admin", "SEMGREP"),
        ("analyst", "SCA"),
        ("admin", "FULL")
    ]
)
def test_authorized_users_can_start_supported_scans(
    app, client, create_user, auth_headers, monkeypatch, role, scan_type
):
    create_user("scanuser", "scanuser@example.com", role=role)
    headers = auth_headers("scanuser")
    monkeypatch.setattr(
        "app.routes.scans.run_security_scan",
        lambda requested_type: {
            "success": True,
            "findings": [],
            "scanner_results": [
                {
                    "scanner": requested_type,
                    "success": True,
                    "total_findings": 0
                }
            ]
        }
    )

    response = client.post(
        "/api/scans/start",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": scan_type}
    )

    assert response.status_code == 201
    result = response.get_json()
    assert result["execution_success"] is True
    assert result["scan"]["scan_type"] == scan_type
    assert result["scan"]["status"] == "completed"
    with app.app_context():
        scan = db.session.get(Scan, result["scan"]["id"])
        assert scan.started_at is not None
        assert scan.completed_at is not None
        assert AuditLog.query.filter_by(action="SCAN_STARTED").count() == 1
        assert AuditLog.query.filter_by(action="SCAN_COMPLETED").count() == 1


def test_viewer_cannot_start_scan(client, create_user, auth_headers):
    create_user("viewer1", "viewer@example.com", role="viewer")
    response = client.post(
        "/api/scans/start",
        headers=auth_headers("viewer1"),
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    assert response.status_code == 403


def test_scan_start_rejects_unsupported_type(
    client, create_user, auth_headers
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    response = client.post(
        "/api/scans/start",
        headers=auth_headers("analyst1"),
        json={"project_name": "Test Project", "scan_type": "CONTAINER"}
    )

    assert response.status_code == 400
    assert response.get_json()["allowed_types"] == [
        "FULL", "SAST", "SCA", "SEMGREP"
    ]


def test_successful_scan_persists_findings_and_counts(
    app, client, create_user, auth_headers, monkeypatch
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    monkeypatch.setattr(
        "app.routes.scans.run_security_scan",
        lambda scan_type: {
            "success": True,
            "findings": [
                {
                    "title": "High severity issue",
                    "severity": "high",
                    "tool_name": "Semgrep"
                },
                {
                    "title": "Unrated dependency issue",
                    "severity": "unknown",
                    "tool_name": "pip-audit"
                }
            ],
            "scanner_results": [
                {"scanner": "Semgrep", "success": True, "total_findings": 1},
                {"scanner": "pip-audit", "success": True, "total_findings": 1}
            ]
        }
    )

    response = client.post(
        "/api/scans/start",
        headers=auth_headers("analyst1"),
        json={"project_name": "Test Project", "scan_type": "FULL"}
    )

    assert response.status_code == 201
    scan_data = response.get_json()["scan"]
    assert scan_data["status"] == "completed"
    assert scan_data["total_findings"] == 2
    assert scan_data["high_count"] == 1
    with app.app_context():
        scan = db.session.get(Scan, scan_data["id"])
        assert Finding.query.filter_by(scan_id=scan.id).count() == 2
        assert scan.completed_at is not None


def test_scanner_failure_marks_scan_failed(
    app, client, create_user, auth_headers, monkeypatch
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    monkeypatch.setattr(
        "app.routes.scans.run_security_scan",
        lambda scan_type: {
            "success": False,
            "error": "Semgrep failed.",
            "findings": [],
            "scanner_results": [
                {
                    "scanner": "Semgrep",
                    "success": False,
                    "error": "Semgrep failed."
                }
            ]
        }
    )

    response = client.post(
        "/api/scans/start",
        headers=auth_headers("analyst1"),
        json={"project_name": "Test Project", "scan_type": "SEMGREP"}
    )

    assert response.status_code == 201
    scan_data = response.get_json()["scan"]
    assert scan_data["status"] == "failed"
    assert response.get_json()["execution_success"] is False
    with app.app_context():
        scan = db.session.get(Scan, scan_data["id"])
        assert scan.started_at is not None
        assert scan.completed_at is not None
        assert AuditLog.query.filter_by(action="SCAN_FAILED").count() == 1


def test_scanner_exception_marks_scan_failed(
    client, create_user, auth_headers, monkeypatch
):
    create_user("analyst1", "analyst@example.com", role="analyst")

    def raise_scanner_error(scan_type):
        raise RuntimeError("Scanner process failed.")

    monkeypatch.setattr(
        "app.routes.scans.run_security_scan",
        raise_scanner_error
    )

    response = client.post(
        "/api/scans/start",
        headers=auth_headers("analyst1"),
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    assert response.status_code == 201
    assert response.get_json()["scan"]["status"] == "failed"


def test_dashboard_requires_login(client):
    response = client.get("/api/dashboard/summary")

    assert response.status_code == 401


def test_dashboard_reports_requires_login(client):
    response = client.get("/api/dashboard/reports")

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
    client, create_user, auth_headers, mark_scan_running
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

    mark_scan_running(scan_id)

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


def test_dashboard_reports_uses_available_json_reports(
    client, create_user, auth_headers, tmp_path, monkeypatch
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    headers = auth_headers("analyst1")
    monkeypatch.setattr(dashboard_routes, "REPORTS_DIR", tmp_path)

    report_data = {
        "bandit-report.json": {
            "results": [{
                "test_name": "assert_used",
                "issue_text": "Use of assert detected.",
                "issue_severity": "MEDIUM",
                "filename": "app/example.py",
                "line_number": 12
            }]
        },
        "semgrep-report.json": {
            "results": [{
                "check_id": "python.lang.security.audit",
                "path": "app/example.py",
                "start": {"line": 8},
                "extra": {
                    "severity": "ERROR",
                    "message": "Semgrep test finding."
                }
            }]
        },
        "dependency-report.json": {
            "dependencies": [{
                "name": "example-package",
                "version": "1.0",
                "vulns": [{"id": "GHSA-test", "description": "Test advisory."}]
            }]
        },
        "trivy-report.json": {
            "Trivy": {"Version": "0.77.0"},
            "Results": [{
                "Target": "example-image",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2026-0001",
                    "Severity": "CRITICAL",
                    "Title": "Test container vulnerability."
                }]
            }]
        },
        "security-gate-report.json": {
            "gate": {
                "gate_status": "PASSED",
                "pipeline_allowed": True,
                "total_findings": 4,
                "severity_counts": {"medium": 1, "high": 1, "critical": 1, "unknown": 1}
            },
            "scanners": [
                {"scanner": "Bandit", "success": True},
                {"scanner": "Semgrep", "success": True},
                {"scanner": "pip-audit", "success": True}
            ]
        }
    }

    for filename, report in report_data.items():
        (tmp_path / filename).write_text(json.dumps(report), encoding="utf-8")

    response = client.get("/api/dashboard/reports", headers=headers)

    assert response.status_code == 200
    data = response.get_json()
    scanners = {scanner["name"]: scanner for scanner in data["scanners"]}

    assert scanners["Bandit"]["status"] == "passed"
    assert scanners["Bandit"]["severity_counts"]["medium"] == 1
    assert scanners["Semgrep"]["severity_counts"]["high"] == 1
    assert scanners["pip-audit"]["severity_counts"]["unknown"] == 1
    assert scanners["Trivy"]["status"] == "report available; execution status unknown"
    assert scanners["Trivy"]["severity_counts"]["critical"] == 1
    assert data["pipeline"]["security_gate"]["status"] == "PASSED"
    assert data["pipeline"]["jenkins_status"] == "unavailable"
    assert data["project"]["trivy"]["version"] == "0.77.0"


def test_dashboard_reports_marks_missing_reports_unavailable(
    client, create_user, auth_headers, tmp_path, monkeypatch
):
    create_user("analyst1", "analyst@example.com", role="analyst")
    headers = auth_headers("analyst1")
    monkeypatch.setattr(dashboard_routes, "REPORTS_DIR", tmp_path)
    (tmp_path / "bandit-report.json").write_text("{", encoding="utf-8")

    response = client.get("/api/dashboard/reports", headers=headers)

    assert response.status_code == 200
    data = response.get_json()
    scanners = {scanner["name"]: scanner for scanner in data["scanners"]}
    assert scanners["Bandit"]["status"] == "invalid"
    assert all(
        scanners[name]["status"] == "unavailable"
        for name in ("Semgrep", "pip-audit", "Trivy")
    )
    assert all(not scanner["available"] for scanner in data["scanners"])
    assert data["pipeline"]["security_gate"]["available"] is False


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
    client, create_user, auth_headers, mark_scan_running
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

    mark_scan_running(scan_id)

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
    client, create_user, auth_headers, mark_scan_running
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    headers = auth_headers("analyst1")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Security Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    mark_scan_running(scan_id)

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
    client, create_user, auth_headers, mark_scan_running
):
    create_user("analyst1", "analyst1@example.com", role="analyst")
    headers = auth_headers("analyst1")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Security Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    mark_scan_running(scan_id)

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
    client, create_user, auth_headers, mark_scan_running
):
    create_user("analyst8", "analyst8@example.com", role="analyst")
    headers = auth_headers("analyst8")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    mark_scan_running(scan_id)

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
    client, create_user, auth_headers, mark_scan_running
):
    create_user("analyst9", "analyst9@example.com", role="analyst")
    headers = auth_headers("analyst9")

    scan_response = client.post(
        "/api/scans/",
        headers=headers,
        json={"project_name": "Test Project", "scan_type": "SAST"}
    )

    scan_id = scan_response.get_json()["scan"]["id"]

    mark_scan_running(scan_id)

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
