import json
import sys
from pathlib import Path

from app.services import security_service

BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "reports"

def run_security_gate(report_dir=REPORTS_DIR):
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)

    scanner_results = []
    findings = []

    scanners = (
        ("Bandit", "bandit-report.json", security_service.run_bandit),
        ("Semgrep", "semgrep-report.json", security_service.run_semgrep),
        ("pip-audit", "dependency-report.json", security_service.run_pip_audit),
    )

    for scanner_name, report_name, scanner in scanners:
        result = scanner()
        raw_report = result.get("raw_report")
        report_data = raw_report if raw_report is not None else {
            key: value for key, value in result.items() if key != "raw_report"
        }

        report_path = report_dir / report_name
        report_path.write_text(
            json.dumps(report_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8"
        )

        print(
            f"{scanner_name}: "
            f"{'SUCCEEDED' if result['success'] else 'FAILED'} "
            f"({result['total_findings']} finding(s))"
        )
        if result.get("error"):
            print(f"  Error: {result['error']}")

        scanner_results.append({
            "scanner": scanner_name,
            "success": result["success"],
            "total_findings": result["total_findings"],
            "report": report_name,
            "error": result.get("error")
        })
        findings.extend(result["findings"])

    scan_result = {
        "success": all(result["success"] for result in scanner_results),
        "findings": findings,
        "scanner_results": scanner_results
    }
    gate_result = security_service.evaluate_security_gate(scan_result)

    print(f"Total findings: {gate_result['total_findings']}")
    print("Severity counts:")
    for severity, count in gate_result["severity_counts"].items():
        print(f"  {severity}: {count}")
    if gate_result["failed_scanners"]:
        print("Failed scanners: " + ", ".join(gate_result["failed_scanners"]))
    print(f"Security gate: {gate_result['gate_status']}")

    gate_report = {
        "gate": gate_result,
        "scanners": scanner_results
    }
    (report_dir / "security-gate-report.json").write_text(
        json.dumps(gate_report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8"
    )

    return gate_result


def main():
    gate_result = run_security_gate()
    return 0 if gate_result["pipeline_allowed"] else 1


if __name__ == "__main__":
    sys.exit(main())
