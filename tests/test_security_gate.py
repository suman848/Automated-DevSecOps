import json

import pytest

from app.services import security_service
from app.services.security_service import evaluate_security_gate
from scripts import run_security_gate as security_gate_runner


@pytest.mark.parametrize(
    ("scan_type", "expected"),
    [
        ("SAST", ["Bandit", "Semgrep"]),
        ("SEMGREP", ["Semgrep"]),
        ("SCA", ["pip-audit"]),
        ("FULL", ["Bandit", "Semgrep", "pip-audit"])
    ]
)
def test_run_security_scan_dispatches_supported_scanners(
    monkeypatch, scan_type, expected
):
    calls = []

    def fake_scanner(name):
        def run():
            calls.append(name)
            return {
                "scanner": name,
                "success": True,
                "findings": [],
                "total_findings": 0
            }

        return run

    for scanner_name, attribute in [
        ("Bandit", "run_bandit"),
        ("Semgrep", "run_semgrep"),
        ("pip-audit", "run_pip_audit")
    ]:
        monkeypatch.setattr(
            security_service,
            attribute,
            fake_scanner(scanner_name)
        )

    result = security_service.run_security_scan(scan_type)

    assert calls == expected
    assert result["success"] is True
    assert [item["scanner"] for item in result["scanner_results"]] == expected


def test_run_security_scan_rejects_unimplemented_types():
    result = security_service.run_security_scan("CONTAINER")

    assert result["success"] is False
    assert result["scanner_results"] == []


def test_run_security_scan_continues_after_scanner_exception(monkeypatch):
    def fail_bandit():
        raise RuntimeError("Bandit failed.")

    monkeypatch.setattr(security_service, "run_bandit", fail_bandit)
    monkeypatch.setattr(
        security_service,
        "run_semgrep",
        lambda: {
            "scanner": "Semgrep",
            "success": True,
            "findings": [],
            "total_findings": 0
        }
    )

    result = security_service.run_security_scan("SAST")

    assert result["success"] is False
    assert [item["scanner"] for item in result["scanner_results"]] == [
        "Bandit", "Semgrep"
    ]
    assert result["scanner_results"][0]["success"] is False


def test_low_findings_allow_pipeline():
    scan_result = {
        "success": True,
        "findings": [
            {"title": "Low issue", "severity": "low"}
        ],
        "scanner_results": [
            {"scanner": "Bandit", "success": True}
        ]
    }

    result = evaluate_security_gate(scan_result)

    assert result["gate_status"] == "PASSED"
    assert result["pipeline_allowed"] is True

def test_high_findings_block_pipeline():
    scan_result = {
        "success": True,
        "findings": [
            {"title": "High issue", "severity": "high"}
        ],
        "scanner_results": [
            {"scanner": "Bandit", "success": True}
        ]
    }

    result = evaluate_security_gate(scan_result)

    assert result["gate_status"] == "BLOCKED"
    assert result["pipeline_allowed"] is False
    assert len(result["blocking_findings"]) == 1

def test_critical_findings_block_pipeline():
    scan_result = {
        "success": True,
        "findings": [
            {"title": "Critical issue", "severity": "critical"}
        ],
        "scanner_results": [
            {"scanner": "Semgrep", "success": True}
        ]
    }

    result = evaluate_security_gate(scan_result)

    assert result["gate_status"] == "BLOCKED"
    assert result["pipeline_allowed"] is False

def test_failed_scanner_blocks_pipeline():
    scan_result = {
        "success": False,
        "findings": [],
        "scanner_results": [
            {"scanner": "Semgrep", "success": False}
        ]
    }

    result = evaluate_security_gate(scan_result)

    assert result["gate_status"] == "BLOCKED"
    assert result["pipeline_allowed"] is False
    assert "Semgrep" in result["failed_scanners"]

def test_medium_findings_allow_pipeline_with_warning_count():
    scan_result = {
        "success": True,
        "findings": [
            {"title": "Medium issue", "severity": "medium"}
        ],
        "scanner_results": [
            {"scanner": "Bandit", "success": True}
        ]
    }

    result = evaluate_security_gate(scan_result)

    assert result["gate_status"] == "PASSED"
    assert result["severity_counts"]["medium"] == 1


def test_runner_saves_scanner_reports_and_gate_result(tmp_path, monkeypatch):
    scanner_results = {
        "run_bandit": {
            "scanner": "Bandit",
            "success": True,
            "returncode": 0,
            "findings": [{"title": "Low issue", "severity": "low"}],
            "total_findings": 1,
            "error": None,
            "raw_report": {"results": [{"issue": "low"}]}
        },
        "run_semgrep": {
            "scanner": "Semgrep",
            "success": True,
            "returncode": 0,
            "findings": [],
            "total_findings": 0,
            "error": None,
            "raw_report": {"results": []}
        },
        "run_pip_audit": {
            "scanner": "pip-audit",
            "success": True,
            "returncode": 0,
            "findings": [],
            "total_findings": 0,
            "error": None,
            "raw_report": {"dependencies": []}
        }
    }

    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_bandit",
        lambda: scanner_results["run_bandit"]
    )
    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_semgrep",
        lambda: scanner_results["run_semgrep"]
    )
    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_pip_audit",
        lambda: scanner_results["run_pip_audit"]
    )
    result = security_gate_runner.run_security_gate(tmp_path)

    assert result["gate_status"] == "PASSED"
    assert json.loads((tmp_path / "bandit-report.json").read_text()) == {
        "results": [{"issue": "low"}]
    }
    assert json.loads((tmp_path / "semgrep-report.json").read_text()) == {
        "results": []
    }
    assert json.loads((tmp_path / "dependency-report.json").read_text()) == {
        "dependencies": []
    }
    assert json.loads(
        (tmp_path / "security-gate-report.json").read_text()
    )["gate"]["gate_status"] == "PASSED"


def test_runner_blocks_when_a_required_scanner_fails(tmp_path, monkeypatch):
    successful_scan = {
        "success": True,
        "returncode": 0,
        "findings": [],
        "total_findings": 0,
        "error": None,
        "raw_report": {"results": []}
    }
    failed_scan = {
        "success": False,
        "returncode": -1,
        "findings": [],
        "total_findings": 0,
        "error": "Semgrep could not execute.",
        "raw_report": None
    }

    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_bandit",
        lambda: {**successful_scan, "scanner": "Bandit"}
    )
    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_semgrep",
        lambda: {**failed_scan, "scanner": "Semgrep"}
    )
    monkeypatch.setattr(
        security_gate_runner.security_service,
        "run_pip_audit",
        lambda: {**successful_scan, "scanner": "pip-audit"}
    )

    result = security_gate_runner.run_security_gate(tmp_path)

    assert result["gate_status"] == "BLOCKED"
    assert result["pipeline_allowed"] is False
    assert result["failed_scanners"] == ["Semgrep"]
    report = json.loads((tmp_path / "semgrep-report.json").read_text())
    assert report["error"] == "Semgrep could not execute."
