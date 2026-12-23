import re
from pathlib import Path


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200

    data = response.get_json()

    assert data["status"] == "healthy"
    assert "Automated DevSecOps" in data["application"]


def test_dashboard_navigation_has_all_section_targets(client):
    response = client.get("/dashboard")

    assert response.status_code == 200
    html = response.get_data(as_text=True)

    for section in (
        "dashboard",
        "pipeline",
        "security-scans",
        "findings",
        "project-info"
    ):
        assert f'href="#{section}"' in html
        assert f'id="{section}"' in html


def test_dashboard_scan_form_offers_only_supported_scan_types(client):
    response = client.get("/dashboard")

    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert 'id="startScanForm"' in html
    assert 'id="scanProjectName"' in html
    assert 'id="scanType"' in html
    for scan_type in ("SAST", "SEMGREP", "SCA", "FULL"):
        assert f'<option value="{scan_type}">' in html


def test_dashboard_javascript_ids_exist_in_rendered_template(client):
    response = client.get("/dashboard")
    assert response.status_code == 200
    html = response.get_data(as_text=True)

    dashboard_js = (
        Path(__file__).resolve().parents[1]
        / "app"
        / "static"
        / "js"
        / "dashboard.js"
    ).read_text(encoding="utf-8-sig")
    referenced_ids = set(re.findall(
        r'document\.getElementById\(["\']([^"\']+)["\']\)',
        dashboard_js
    ))
    referenced_ids.update(re.findall(
        r'setText\(["\']([^"\']+)["\']',
        dashboard_js
    ))
    rendered_ids = set(re.findall(r'\bid="([^"]+)"', html))

    assert referenced_ids <= rendered_ids, (
        f"Dashboard JavaScript references missing HTML IDs: "
        f"{sorted(referenced_ids - rendered_ids)}"
    )