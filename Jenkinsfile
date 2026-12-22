pipeline {
    agent any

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
                    python3.12 --version
                    python3.12 -m venv .venv
                    .venv/bin/python -m pip install --upgrade pip
                    .venv/bin/python -m pip install -r app/requirements-dev.txt semgrep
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
                    docker --version
                    trivy --version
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