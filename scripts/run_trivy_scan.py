import argparse
import sys
from pathlib import Path

from app.services import security_service

BASE_DIR = Path(__file__).resolve().parents[1]
REPORTS_DIR = BASE_DIR / "reports"
DOCKERFILE = BASE_DIR / "Dockerfile"
DEFAULT_IMAGE_TAG = "automated-devsecops:trivy-scan"


def run_container_security_scan(image_tag=DEFAULT_IMAGE_TAG, report_dir=REPORTS_DIR):
    report_dir = Path(report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    report_path = report_dir / "trivy-report.json"

    try:
        report_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as error:
        print(f"Unable to clear the previous Trivy report: {error}")
        return security_service.evaluate_security_gate({
            "success": False,
            "findings": [],
            "scanner_results": [{
                "scanner": "Trivy report preparation",
                "success": False
            }]
        })

    print(f"Building Docker image: {image_tag}")
    build_result = security_service.execute_command(
        [
            "docker", "build", "--pull", "--no-cache",
            "--file", str(DOCKERFILE),
            "--tag", image_tag,
            str(BASE_DIR)
        ],
        timeout=900
    )

    findings = []
    scanner_results = []

    if not build_result["success"]:
        scanner_results.append({
            "scanner": "Docker image build",
            "success": False
        })
        error = build_result["stderr"] or "Docker image build failed."
        print(f"Docker image build: FAILED\n  Error: {error}")
    else:
        print("Docker image build: SUCCEEDED")
        trivy_result = security_service.run_trivy_scan(image_tag, report_path)
        scanner_results.append({
            "scanner": "Trivy",
            "success": trivy_result["success"]
        })
        findings = trivy_result["findings"]
        print(
            "Trivy: "
            f"{'SUCCEEDED' if trivy_result['success'] else 'FAILED'} "
            f"({trivy_result['total_findings']} finding(s))"
        )
        if trivy_result.get("error"):
            print(f"  Error: {trivy_result['error']}")
        if trivy_result["success"]:
            print(f"Trivy JSON report: {report_path}")

    gate_result = security_service.evaluate_security_gate({
        "success": all(result["success"] for result in scanner_results),
        "findings": findings,
        "scanner_results": scanner_results
    })

    print("Vulnerability counts:")
    for severity in ("critical", "high", "medium", "low"):
        print(f"  {severity.upper()}: {gate_result['severity_counts'][severity]}")
    if gate_result["severity_counts"]["unknown"]:
        print(f"  UNKNOWN: {gate_result['severity_counts']['unknown']}")
    if gate_result["failed_scanners"]:
        print("Failed checks: " + ", ".join(gate_result["failed_scanners"]))
    print(f"Container security gate: {gate_result['gate_status']}")

    return gate_result


def main():
    parser = argparse.ArgumentParser(
        description="Build the application image, scan it with Trivy, and apply the existing security gate."
    )
    parser.add_argument(
        "--image-tag",
        default=DEFAULT_IMAGE_TAG,
        help=f"Docker image tag to build and scan (default: {DEFAULT_IMAGE_TAG})"
    )
    arguments = parser.parse_args()

    gate_result = run_container_security_scan(arguments.image_tag)
    return 0 if gate_result["pipeline_allowed"] else 1


if __name__ == "__main__":
    sys.exit(main())
