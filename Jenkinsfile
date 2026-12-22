pipeline {
    agent {
        label 'linux && docker'
    }

    stages {
        stage('Prepare fresh security reports') {
            steps {
                sh '''
                    mkdir -p reports
                    rm -f reports/bandit-report.json \
                        reports/semgrep-report.json \
                        reports/dependency-report.json \
                        reports/security-gate-report.json \
                        reports/trivy-report.json
                '''
            }
        }

        stage('Set up Python 3.12') {
            steps {
                sh '''
                    set -eu
                    if ! command -v python3.12 >/dev/null 2>&1; then
                        echo "ERROR: Python 3.12 is required on this Jenkins agent (python3.12 not found)." >&2
                        exit 1
                    fi
                    if ! python3.12 -m venv --help >/dev/null 2>&1; then
                        echo "ERROR: Python 3.12 venv support is required on this Jenkins agent." >&2
                        exit 1
                    fi
                    python3.12 --version
                    rm -rf .venv
                    if ! python3.12 -m venv .venv; then
                        echo "ERROR: Unable to create a fresh Python 3.12 virtual environment." >&2
                        exit 1
                    fi
                    .venv/bin/python -m pip install --upgrade "pip==26.2.0"
                    .venv/bin/python -m pip install -r app/requirements-dev.txt "semgrep==1.190.0"
                '''
            }
        }

        stage('Unit tests') {
            steps {
                sh '.venv/bin/python -m pytest'
            }
        }

        stage('Security scans and gate') {
            steps {
                catchError(buildResult: 'FAILURE', stageResult: 'FAILURE') {
                    sh '.venv/bin/python -m scripts.run_security_gate'
                }
            }
        }

        stage('Check Docker and Trivy') {
            steps {
                sh '''
                    set -eu
                    if ! command -v docker >/dev/null 2>&1; then
                        echo "ERROR: Docker CLI is required on this Jenkins agent." >&2
                        exit 1
                    fi
                    docker --version
                    if ! docker info >/dev/null 2>&1; then
                        echo "ERROR: Docker is installed but the Jenkins agent cannot access the Docker daemon." >&2
                        exit 1
                    fi
                    if ! command -v trivy >/dev/null 2>&1; then
                        echo "ERROR: Trivy 0.77.0 is required on this Jenkins agent (trivy not found)." >&2
                        exit 1
                    fi
                    if ! trivy_output="$(trivy --version 2>&1)"; then
                        echo "ERROR: Trivy was found but could not be executed." >&2
                        exit 1
                    fi
                    trivy_version="$(printf '%s\n' "$trivy_output" | sed -n '1s/^Version: //p')"
                    if [ "$trivy_version" != "0.77.0" ]; then
                        echo "ERROR: Trivy 0.77.0 is required; found '${trivy_version:-unknown}'." >&2
                        exit 1
                    fi
                    printf 'Trivy version verified: %s\n' "$trivy_version"
                '''
            }
        }

        stage('Build and scan Docker image') {
            steps {
                sh '.venv/bin/python -m scripts.run_trivy_scan'
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'reports/*.json', allowEmptyArchive: true
        }
    }
}