
import json
import os
import platform
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy import func

from app.extensions import db
from app.models import User, Scan, Finding
from app.services.security_service import parse_trivy_report

dashboard_bp = Blueprint("dashboard", __name__)
REPORTS_DIR = Path(__file__).resolve().parents[2] / "reports"
REPORT_FILES = {
    "Bandit": "bandit-report.json",
    "Semgrep": "semgrep-report.json",
    "pip-audit": "dependency-report.json",
    "Trivy": "trivy-report.json"
}
PIPELINE_STAGES = (
    "Prepare fresh security reports",
    "Set up Python 3.12",
    "Unit tests",
    "Security scans and gate",
    "Check Docker and Trivy",
    "Build and scan Docker image"
)
SEVERITY_LEVELS = ("critical", "high", "medium", "low", "unknown")


def _read_report(filename):
    report_path = REPORTS_DIR / filename

    try:
        report_text = report_path.read_text(encoding="utf-8")
        modified_at = datetime.fromtimestamp(
            report_path.stat().st_mtime,
            timezone.utc
        ).isoformat()
    except FileNotFoundError:
        return None, "Report file is not available.", None
    except (OSError, UnicodeDecodeError) as error:
        return None, f"Report file could not be read: {error}", None

    try:
        report = json.loads(report_text)
    except json.JSONDecodeError as error:
        return None, f"Report contains invalid JSON: {error}", modified_at

    if not isinstance(report, dict):
        return None, "Report must contain a JSON object.", modified_at

    return report, None, modified_at


def _severity(value):
    severity = str(value or "unknown").lower()
    return severity if severity in SEVERITY_LEVELS else "unknown"


def _normalize_findings(scanner, report):
    findings = []

    if scanner == "Bandit":
        results = report.get("results")
        if not isinstance(results, list):
            raise ValueError("Bandit report is missing its results list.")

        for issue in results:
            if not isinstance(issue, dict):
                raise ValueError("Bandit report contains an invalid result.")
            findings.append({
                "title": issue.get("test_name") or issue.get("test_id") or "Bandit finding",
                "description": issue.get("issue_text") or "",
                "severity": _severity(issue.get("issue_severity")),
                "location": issue.get("filename") or "",
                "line": issue.get("line_number")
            })

    elif scanner == "Semgrep":
        results = report.get("results")
        if not isinstance(results, list):
            raise ValueError("Semgrep report is missing its results list.")

        for issue in results:
            if not isinstance(issue, dict):
                raise ValueError("Semgrep report contains an invalid result.")
            extra = issue.get("extra")
            if not isinstance(extra, dict):
                extra = {}
            raw_severity = str(extra.get("severity", "WARNING")).upper()
            severity = {
                "ERROR": "high",
                "WARNING": "medium"
            }.get(raw_severity, "low")
            start = issue.get("start")
            if not isinstance(start, dict):
                start = {}
            findings.append({
                "title": issue.get("check_id") or "Semgrep finding",
                "description": extra.get("message") or "",
                "severity": severity,
                "location": issue.get("path") or "",
                "line": start.get("line")
            })

    elif scanner == "pip-audit":
        dependencies = report.get("dependencies")
        if not isinstance(dependencies, list):
            raise ValueError("pip-audit report is missing its dependencies list.")

        for dependency in dependencies:
            if not isinstance(dependency, dict):
                raise ValueError("pip-audit report contains an invalid dependency.")
            vulnerabilities = dependency.get("vulns") or []
            if not isinstance(vulnerabilities, list):
                raise ValueError("pip-audit report contains an invalid vulnerabilities list.")
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    raise ValueError("pip-audit report contains an invalid vulnerability.")
                vulnerability_id = vulnerability.get("id") or "Unknown vulnerability"
                findings.append({
                    "title": f"{dependency.get('name', 'Unknown package')}: {vulnerability_id}",
                    "description": vulnerability.get("description") or "",
                    "severity": _severity(vulnerability.get("severity")),
                    "location": "app/requirements.txt",
                    "line": None
                })

    elif scanner == "Trivy":
        findings, error = parse_trivy_report(report)
        if error:
            raise ValueError(error)
        findings = [
            {
                "title": finding["title"],
                "description": finding["description"],
                "severity": _severity(finding["severity"]),
                "location": finding["file_path"] or "",
                "line": finding["line_number"]
            }
            for finding in findings
        ]

    return findings


def _severity_counts(findings):
    counts = {severity: 0 for severity in SEVERITY_LEVELS}
    for finding in findings:
        counts[_severity(finding.get("severity"))] += 1
    return counts


def _scanner_results(gate_report):
    gate_scanners = {}
    if isinstance(gate_report, dict):
        scanner_entries = gate_report.get("scanners")
        if isinstance(scanner_entries, list):
            for item in scanner_entries:
                if (
                    isinstance(item, dict)
                    and isinstance(item.get("scanner"), str)
                ):
                    gate_scanners[item["scanner"].lower()] = item

    results = []
    for scanner, filename in REPORT_FILES.items():
        report, error, modified_at = _read_report(filename)
        result = {
            "name": scanner,
            "available": False,
            "status": "unavailable",
            "message": error,
            "report_modified_at": modified_at,
            "version": None,
            "severity_counts": {severity: 0 for severity in SEVERITY_LEVELS},
            "findings": []
        }

        if report is None:
            if error and (
                error.startswith("Report contains invalid JSON:")
                or error == "Report must contain a JSON object."
            ):
                result["status"] = "invalid"
            results.append(result)
            continue

        try:
            findings = _normalize_findings(scanner, report)
        except ValueError as error:
            result.update({
                "status": "invalid",
                "message": str(error)
            })
            results.append(result)
            continue

        gate_scanner = gate_scanners.get(scanner.lower())
        if isinstance(gate_scanner, dict) and isinstance(
            gate_scanner.get("success"), bool
        ):
            status = "passed" if gate_scanner["success"] else "failed"
            message = gate_scanner.get("error")
        else:
            status = "report available; execution status unknown"
            message = "No scanner execution status was recorded in the gate report."

        version = None
        if scanner == "Trivy":
            trivy_metadata = report.get("Trivy")
            if isinstance(trivy_metadata, dict):
                version = trivy_metadata.get("Version")

        result.update({
            "available": True,
            "status": status,
            "message": message,
            "version": version,
            "severity_counts": _severity_counts(findings),
            "findings": findings
        })
        results.append(result)

    return results


def _pipeline_information(gate_report, gate_error):
    gate = gate_report.get("gate") if isinstance(gate_report, dict) else None
    if isinstance(gate, dict):
        security_gate = {
            "available": True,
            "status": gate.get("gate_status") or "unknown",
            "pipeline_allowed": gate.get("pipeline_allowed"),
            "total_findings": gate.get("total_findings"),
            "severity_counts": gate.get("severity_counts") or {}
        }
    else:
        security_gate = {
            "available": False,
            "status": "unavailable",
            "message": gate_error or "Gate status is not present in the report."
        }

    return {
        "jenkins_status": "unavailable",
        "jenkins_message": "No live Jenkins API is configured; build status is not known.",
        "stages": [
            {"name": stage, "status": "unavailable"}
            for stage in PIPELINE_STAGES
        ],
        "security_gate": security_gate
    }


def _project_information(scanner_results):
    runtime_branch = os.getenv("GIT_BRANCH") or os.getenv("BRANCH_NAME")
    trivy_report = next(
        (result for result in scanner_results if result["name"] == "Trivy"),
        None
    )

    return {
        "repository_url": "https://github.com/suman848/Automated-DevSecOps",
        "branch": runtime_branch or "main",
        "branch_source": (
            "runtime environment"
            if runtime_branch
            else "repository default; active runtime branch is not exposed"
        ),
        "python_version": platform.python_version(),
        "docker": {
            "image_definition": "python:3.12-alpine3.23 (Dockerfile)",
            "daemon_status": "unavailable from the Flask application"
        },
        "trivy": {
            "version": trivy_report.get("version") if trivy_report else None,
            "report_available": bool(trivy_report and trivy_report["available"])
        }
    }


@dashboard_bp.route("/summary", methods=["GET"])
@jwt_required()
def dashboard_summary():
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    # Admins can see all projects. Other users see their own scans.
    if user.role == "admin":
        scan_query = Scan.query
    else:
        scan_query = Scan.query.filter_by(user_id=user_id)

    scans = scan_query.all()
    scan_ids = [scan.id for scan in scans]

    if scan_ids:
        finding_query = Finding.query.filter(
            Finding.scan_id.in_(scan_ids)
        )
    else:
        finding_query = Finding.query.filter(False)

    total_findings = finding_query.count()

    severity_counts = (
        db.session.query(
            func.lower(Finding.severity),
            func.count(Finding.id)
        )
        .filter(Finding.scan_id.in_(scan_ids))
        .group_by(func.lower(Finding.severity))
        .all()
        if scan_ids else []
    )

    severity_distribution = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0
    }

    for severity, count in severity_counts:
        if severity in severity_distribution:
            severity_distribution[severity] = count

    recent_scans = (
        scan_query
        .order_by(Scan.created_at.desc())
        .limit(5)
        .all()
    )

    return jsonify({
        "summary": {
            "total_scans": len(scans),
            "completed_scans": sum(
                1 for scan in scans if scan.status == "completed"
            ),
            "running_scans": sum(
                1 for scan in scans if scan.status == "running"
            ),
            "failed_scans": sum(
                1 for scan in scans if scan.status == "failed"
            ),
            "total_findings": total_findings
        },
        "severity_distribution": severity_distribution,
        "recent_scans": [
            scan.to_dict() for scan in recent_scans
        ]
    }), 200


@dashboard_bp.route("/findings", methods=["GET"])
@jwt_required()
def dashboard_findings():
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    query = db.session.query(Finding).join(Scan)

    if user.role != "admin":
        query = query.filter(Scan.user_id == user_id)

    findings = query.order_by(
        Finding.created_at.desc()
    ).limit(100).all()

    return jsonify({
        "total_returned": len(findings),
        "findings": [
            finding.to_dict() for finding in findings
        ]
    }), 200


@dashboard_bp.route("/reports", methods=["GET"])
@jwt_required()
def dashboard_reports():
    user_id = int(get_jwt_identity())
    user = db.session.get(User, user_id)

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    gate_report, gate_error, _ = _read_report("security-gate-report.json")
    scanners = _scanner_results(gate_report)

    return jsonify({
        "scanners": scanners,
        "pipeline": _pipeline_information(gate_report, gate_error),
        "project": _project_information(scanners)
    }), 200
