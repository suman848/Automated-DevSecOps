import json
from pathlib import Path

import pytest

from scripts import run_trivy_scan


def _trivy_report(*severities):
    return {
        "SchemaVersion": 2,
        "ArtifactName": "automated-devsecops:unit-test",
        "ArtifactType": "container_image",
        "Results": [{
            "Target": "python-pkg",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": f"CVE-2026-{index:04}",
                    "Severity": severity,
                    "Title": f"{severity} test vulnerability"
                }
                for index, severity in enumerate(severities, start=1)
            ]
        }]
    }


def _mock_commands(
    monkeypatch,
    report_text=None,
    trivy_success=True,
    docker_success=True
):
    commands = []

    def fake_execute_command(command, timeout=300):
        commands.append((command, timeout))
        if command[0] == "docker":
            return {
                "success": docker_success,
                "returncode": 0 if docker_success else 1,
                "stdout": "",
                "stderr": "" if docker_success else "Docker build failed."
            }

        report_path = Path(command[command.index("--output") + 1])
        if report_text is not None:
            report_path.write_text(report_text, encoding="utf-8")
        return {
            "success": trivy_success,
            "returncode": 0 if trivy_success else 1,
            "stdout": "",
            "stderr": "" if trivy_success else "Trivy scan failed."
        }

    monkeypatch.setattr(
        run_trivy_scan.security_service,
        "execute_command",
        fake_execute_command
    )
    return commands


def test_trivy_scan_succeeds_and_reports_severity_counts(
    tmp_path, monkeypatch, capsys
):
    report = _trivy_report("MEDIUM", "LOW")
    commands = _mock_commands(
        monkeypatch,
        report_text=json.dumps(report)
    )

    result = run_trivy_scan.run_container_security_scan(
        image_tag="automated-devsecops:unit-test",
        report_dir=tmp_path
    )

    assert result["gate_status"] == "PASSED"
    assert result["severity_counts"]["medium"] == 1
    assert result["severity_counts"]["low"] == 1
    assert json.loads((tmp_path / "trivy-report.json").read_text()) == report
    assert commands[0][0][:2] == ["docker", "build"]
    assert commands[1][0][:2] == ["trivy", "image"]
    assert "--scanners" in commands[1][0]
    assert "vuln" in commands[1][0]
    assert "MEDIUM" in capsys.readouterr().out


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_high_and_critical_vulnerabilities_block_pipeline(
    severity, tmp_path, monkeypatch
):
    _mock_commands(monkeypatch, report_text=json.dumps(_trivy_report(severity)))

    result = run_trivy_scan.run_container_security_scan(
        image_tag="automated-devsecops:unit-test",
        report_dir=tmp_path
    )

    assert result["gate_status"] == "BLOCKED"
    assert result["pipeline_allowed"] is False
    assert result["severity_counts"][severity.lower()] == 1


def test_trivy_execution_failure_blocks_pipeline(tmp_path, monkeypatch):
    commands = _mock_commands(monkeypatch, trivy_success=False)

    result = run_trivy_scan.run_container_security_scan(
        image_tag="automated-devsecops:unit-test",
        report_dir=tmp_path
    )

    assert result["gate_status"] == "BLOCKED"
    assert result["failed_scanners"] == ["Trivy"]
    assert not (tmp_path / "trivy-report.json").exists()
    assert len(commands) == 2


@pytest.mark.parametrize(
    "invalid_report",
    ["not valid JSON", json.dumps({"SchemaVersion": 2, "Results": "invalid"})]
)
def test_invalid_trivy_report_blocks_pipeline(
    invalid_report, tmp_path, monkeypatch
):
    _mock_commands(monkeypatch, report_text=invalid_report)

    result = run_trivy_scan.run_container_security_scan(
        image_tag="automated-devsecops:unit-test",
        report_dir=tmp_path
    )

    assert result["gate_status"] == "BLOCKED"
    assert result["failed_scanners"] == ["Trivy"]


def test_docker_build_failure_skips_scan_and_blocks_pipeline(tmp_path, monkeypatch):
    commands = _mock_commands(monkeypatch, docker_success=False)

    result = run_trivy_scan.run_container_security_scan(
        image_tag="automated-devsecops:unit-test",
        report_dir=tmp_path
    )

    assert result["gate_status"] == "BLOCKED"
    assert result["failed_scanners"] == ["Docker image build"]
    assert len(commands) == 1
    assert not (tmp_path / "trivy-report.json").exists()
