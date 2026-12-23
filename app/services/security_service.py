import json
import shutil
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
APP_DIR = BASE_DIR / "app"
REQUIREMENTS_FILE = APP_DIR / "requirements.txt"


def execute_command(command, timeout=300):
    try:
        result = subprocess.run(
            command,
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True, encoding="utf-8", errors="replace",
            timeout=timeout,
            shell=False
        )

        return {
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr or "",
            "success": result.returncode == 0
        }

    except subprocess.TimeoutExpired:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": "Security scan timed out.",
            "success": False
        }

    except OSError as error:
        return {
            "returncode": -1,
            "stdout": "",
            "stderr": str(error),
            "success": False
        }


def run_bandit():
    command = [
        sys.executable, "-m", "bandit",
        "-r", str(APP_DIR),
        "-f", "json"
    ]

    result = execute_command(command)
    findings = []
    report = None

    if result["stdout"]:
        try:
            report = json.loads(result["stdout"])

            for issue in report.get("results", []):
                findings.append({
                    "title": issue.get("test_name", "Bandit security issue"),
                    "description": issue.get("issue_text", ""),
                    "severity": issue.get("issue_severity", "LOW").lower(),
                    "category": "Static Application Security Testing",
                    "file_path": issue.get("filename"),
                    "line_number": issue.get("line_number"),
                    "tool_name": "Bandit",
                    "cve_id": None
                })

        except json.JSONDecodeError:
            result["stderr"] += "\nUnable to parse Bandit JSON report."

    if report is None and "Unable to parse" not in result["stderr"]:
        result["stderr"] += "\nBandit did not produce a JSON report."

    success = (
        result["returncode"] in (0, 1)
        and report is not None
        and "Unable to parse" not in result["stderr"]
    )

    return {
        "scanner": "Bandit",
        "success": success,
        "returncode": result["returncode"],
        "findings": findings,
        "total_findings": len(findings),
        "error": None if success else (
            result["stderr"] or f"Bandit exited with code {result['returncode']}."
        ),
        "raw_report": report
    }


def run_pip_audit():
    command = [
        sys.executable, "-m", "pip_audit",
        "-r", str(REQUIREMENTS_FILE),
        "-f", "json"
    ]

    result = execute_command(command)
    findings = []
    report = None

    if result["stdout"]:
        try:
            report = json.loads(result["stdout"])

            for dependency in report.get("dependencies", []):
                package_name = dependency.get("name", "Unknown package")
                package_version = dependency.get("version", "Unknown")

                for vulnerability in dependency.get("vulns", []):
                    vulnerability_id = vulnerability.get("id", "Unknown ID")
                    description = vulnerability.get(
                        "description",
                        "Known vulnerability in dependency."
                    )
                    fixes = vulnerability.get("fix_versions", [])

                    if fixes:
                        description += (
                            " Recommended fixed version(s): "
                            + ", ".join(fixes)
                        )

                    findings.append({
                        "title": f"{package_name}: {vulnerability_id}",
                        "description": (
                            f"Installed version: {package_version}. "
                            f"{description}"
                        ),
                        "severity": "unknown",
                        "category": "Software Composition Analysis",
                        "file_path": "app/requirements.txt",
                        "line_number": None,
                        "tool_name": "pip-audit",
                        "cve_id": vulnerability_id
                    })

        except json.JSONDecodeError:
            result["stderr"] += "\nUnable to parse pip-audit JSON report."

    if report is None and "Unable to parse" not in result["stderr"]:
        result["stderr"] += "\npip-audit did not produce a JSON report."

    success = (
        result["returncode"] in (0, 1)
        and report is not None
        and "Unable to parse" not in result["stderr"]
    )

    return {
        "scanner": "pip-audit",
        "success": success,
        "returncode": result["returncode"],
        "findings": findings,
        "total_findings": len(findings),
        "error": None if success else (
            result["stderr"] or f"pip-audit exited with code {result['returncode']}."
        ),
        "raw_report": report
    }


def run_semgrep():
    semgrep_path = shutil.which("semgrep")

    if not semgrep_path:
        executable = "semgrep.exe" if sys.platform == "win32" else "semgrep"
        environment_semgrep = Path(sys.executable).with_name(executable)
        if environment_semgrep.is_file():
            semgrep_path = str(environment_semgrep)

    if not semgrep_path:
        return {
            "scanner": "Semgrep",
            "success": False,
            "returncode": -1,
            "findings": [],
            "total_findings": 0,
            "error": "Semgrep CLI not found in PATH."
        }

    command = [
        semgrep_path,
        "scan",
        "--config", "p/python",
        "--json",
        "--metrics=off",
        str(APP_DIR)
    ]

    result = execute_command(command, timeout=300)
    findings = []
    report = None

    if result["stdout"]:
        try:
            report = json.loads(result["stdout"])

            for issue in report.get("results", []):
                extra = issue.get("extra", {})
                severity_value = str(
                    extra.get("severity", "WARNING")
                ).upper()

                if severity_value == "ERROR":
                    severity = "high"
                elif severity_value == "WARNING":
                    severity = "medium"
                else:
                    severity = "low"

                findings.append({
                    "title": issue.get("check_id", "Semgrep security issue"),
                    "description": extra.get("message", ""),
                    "severity": severity,
                    "category": "Static Application Security Testing",
                    "file_path": issue.get("path"),
                    "line_number": issue.get("start", {}).get("line"),
                    "tool_name": "Semgrep",
                    "cve_id": None
                })

        except json.JSONDecodeError:
            result["stderr"] += "\nUnable to parse Semgrep JSON report."

    if report is None and "Unable to parse" not in result["stderr"]:
        result["stderr"] += "\nSemgrep did not produce a JSON report."

    success = (
        result["returncode"] in (0, 1)
        and report is not None
        and "Unable to parse" not in result["stderr"]
    )

    return {
        "scanner": "Semgrep",
        "success": success,
        "returncode": result["returncode"],
        "findings": findings,
        "total_findings": len(findings),
        "error": None if success else (
            result["stderr"] or f"Semgrep exited with code {result['returncode']}."
        ),
        "raw_report": report
    }


def parse_trivy_report(report):
    if not isinstance(report, dict) or "Results" not in report:
        return [], "Trivy JSON report is missing its Results field."

    results = report["Results"]
    if results is not None and not isinstance(results, list):
        return [], "Trivy JSON report has an invalid Results field."

    findings = []
    for target in results or []:
        if not isinstance(target, dict):
            return [], "Trivy JSON report contains an invalid scan result."

        vulnerabilities = target.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            return [], "Trivy JSON report has an invalid vulnerabilities list."

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                return [], "Trivy JSON report contains an invalid vulnerability."

            findings.append({
                "title": vulnerability.get(
                    "VulnerabilityID", "Trivy vulnerability"
                ),
                "description": vulnerability.get(
                    "Title", vulnerability.get("Description", "")
                ),
                "severity": str(
                    vulnerability.get("Severity", "unknown")
                ).lower(),
                "category": "Container Image Vulnerability",
                "file_path": target.get("Target"),
                "line_number": None,
                "tool_name": "Trivy",
                "cve_id": vulnerability.get("VulnerabilityID")
            })

    return findings, None


def run_trivy_scan(image_name, report_path):
    report_path = Path(report_path)

    try:
        report_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as error:
        return {
            "scanner": "Trivy",
            "success": False,
            "returncode": -1,
            "findings": [],
            "total_findings": 0,
            "error": f"Unable to clear the previous Trivy report: {error}",
            "raw_report": None
        }

    command = [
        "trivy", "image",
        "--scanners", "vuln",
        "--format", "json",
        "--output", str(report_path),
        "--exit-code", "0",
        "--no-progress",
        image_name
    ]
    result = execute_command(command, timeout=600)

    try:
        report_text = report_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        report = None
        findings = []
        report_error = "Trivy did not generate a JSON report."
    except UnicodeDecodeError:
        report = None
        findings = []
        report_error = "Trivy report is not valid UTF-8."
    except OSError as error:
        report = None
        findings = []
        report_error = f"Unable to read the Trivy report: {error}"
    else:
        try:
            report = json.loads(report_text)
        except json.JSONDecodeError as error:
            report = None
            findings = []
            report_error = f"Unable to parse the Trivy JSON report: {error}"
        else:
            findings, report_error = parse_trivy_report(report)

    success = result["success"] and report_error is None
    error = result["stderr"] or None
    if report_error:
        error = f"{error}\n{report_error}" if error else report_error

    return {
        "scanner": "Trivy",
        "success": success,
        "returncode": result["returncode"],
        "findings": findings,
        "total_findings": len(findings),
        "error": error if not success else None,
        "raw_report": report
    }


def run_security_scan(scan_type):
    if not isinstance(scan_type, str):
        return {
            "success": False,
            "error": "Scan type must be a string.",
            "findings": [],
            "total_findings": 0,
            "scanner_results": []
        }

    scan_type = scan_type.upper().strip()
    scanners = {
        "SAST": (("Bandit", run_bandit), ("Semgrep", run_semgrep)),
        "SEMGREP": (("Semgrep", run_semgrep),),
        "SCA": (("pip-audit", run_pip_audit),)
    }

    if scan_type == "FULL":
        selected_scanners = [
            ("Bandit", run_bandit),
            ("Semgrep", run_semgrep),
            ("pip-audit", run_pip_audit)
        ]
    else:
        selected_scanners = scanners.get(scan_type, ())

    if not selected_scanners:
        return {
            "success": False,
            "error": f"Scanner not configured for scan type: {scan_type}",
            "findings": [],
            "total_findings": 0,
            "scanner_results": []
        }

    results = []
    for scanner_name, scanner in selected_scanners:
        try:
            result = scanner()
        except Exception as error:
            result = {
                "scanner": scanner_name,
                "success": False,
                "findings": [],
                "total_findings": 0,
                "error": (
                    f"{scanner_name} raised {type(error).__name__}: {error}"
                )
            }

        if not isinstance(result, dict):
            result = {
                "scanner": scanner_name,
                "success": False,
                "findings": [],
                "total_findings": 0,
                "error": f"{scanner_name} returned an invalid result."
            }
        else:
            result = dict(result)
            result["scanner"] = result.get("scanner") or scanner_name
            if not isinstance(result.get("success"), bool):
                result["success"] = False
                result["error"] = (
                    result.get("error")
                    or f"{scanner_name} returned no execution status."
                )
            if not isinstance(result.get("findings"), list):
                result["success"] = False
                result["findings"] = []
                result["error"] = (
                    result.get("error")
                    or f"{scanner_name} returned an invalid findings list."
                )

        results.append(result)

    all_findings = []
    for result in results:
        all_findings.extend(result["findings"])

    return {
        "scan_type": scan_type,
        "success": all(result["success"] for result in results),
        "total_findings": len(all_findings),
        "findings": all_findings,
        "scanner_results": results
    }



def evaluate_security_gate(scan_result):
    """
    Evaluate scan findings and decide whether the pipeline can continue.
    Critical and high findings block the pipeline.
    Scanner execution failures also block the pipeline.
    """

    findings = scan_result.get("findings", [])

    blocking_severities = {"critical", "high"}

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unknown": 0
    }

    blocking_findings = []

    for finding in findings:
        severity = str(
            finding.get("severity", "unknown")
        ).lower()

        if severity not in severity_counts:
            severity = "unknown"

        severity_counts[severity] += 1

        if severity in blocking_severities:
            blocking_findings.append(finding)

    scanner_results = scan_result.get("scanner_results", [])

    failed_scanners = [
        result.get("scanner", "Unknown scanner")
        for result in scanner_results
        if not result.get("success", False)
    ]

    scan_execution_success = scan_result.get(
        "success", False
    )

    passed = (
        scan_execution_success
        and not failed_scanners
        and not blocking_findings
    )

    return {
        "gate_status": "PASSED" if passed else "BLOCKED",
        "pipeline_allowed": passed,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "blocking_findings": blocking_findings,
        "failed_scanners": failed_scanners,
        "policy": {
            "blocking_severities": ["critical", "high"],
            "warning_severities": ["medium", "unknown"],
            "allowed_severities": ["low"]
        }
    }
