from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_github_actions_orders_tests_scans_and_report_upload():
    workflow = yaml.load(
        (PROJECT_ROOT / ".github" / "workflows" / "devsecops.yml").read_text(
            encoding="utf-8"
        ),
        Loader=yaml.BaseLoader
    )
    steps = workflow["jobs"]["security-gate"]["steps"]
    step_names = [step["name"] for step in steps]

    tests_index = step_names.index("Run unit tests")
    source_scan_index = step_names.index("Run security scans and security gate")
    image_scan_index = step_names.index("Build and scan Docker image")
    upload_index = step_names.index("Upload security reports")

    assert tests_index < source_scan_index < image_scan_index < upload_index
    assert steps[upload_index]["if"] == "always()"
    assert steps[upload_index]["with"]["path"] == "reports/*.json"
    assert "python -m scripts.run_security_gate" in steps[source_scan_index]["run"]
    assert "python -m scripts.run_trivy_scan" in steps[image_scan_index]["run"]
    trivy_setup = steps[step_names.index("Set up Trivy")]
    assert trivy_setup["if"].startswith("${{ always()")
    assert trivy_setup["uses"] == (
        "aquasecurity/setup-trivy@e07451d2e059ed86c2870430ea286b3a9e0bf241"
    )
    assert trivy_setup["with"]["version"] == "v0.77.0"
    assert "steps.unit-tests.outcome == 'success'" in steps[image_scan_index]["if"]
    assert not any("deploy" in name.lower() for name in step_names)


def test_github_and_jenkins_call_the_same_gate_entrypoints():
    workflow_text = (
        PROJECT_ROOT / ".github" / "workflows" / "devsecops.yml"
    ).read_text(encoding="utf-8")
    jenkins_text = (PROJECT_ROOT / "Jenkinsfile").read_text(encoding="utf-8")
    source_runner = (PROJECT_ROOT / "scripts" / "run_security_gate.py").read_text(
        encoding="utf-8"
    )

    for scanner in ("run_bandit", "run_semgrep", "run_pip_audit"):
        assert scanner in source_runner

    for entrypoint in ("scripts.run_security_gate", "scripts.run_trivy_scan"):
        assert entrypoint in workflow_text
        assert entrypoint in jenkins_text

    assert "archiveArtifacts" in jenkins_text
    assert "post {\n        always" in jenkins_text
    assert "catchError(buildResult: 'FAILURE', stageResult: 'FAILURE')" in jenkins_text
    assert "docker push" not in jenkins_text.lower()
