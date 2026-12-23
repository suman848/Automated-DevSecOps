const token = sessionStorage.getItem("devsecops_token");

if (!token) {
    window.location.replace("/login");
} else {
    const headers = {
        "Authorization": `Bearer ${token}`
    };
    const message = document.getElementById("dashboardMessage");
    const navLinks = Array.from(
        document.querySelectorAll(".sidebar nav a[data-section]")
    );
    const sections = Array.from(
        document.querySelectorAll(".dashboard-section")
    );
    const sectionIds = new Set(sections.map(section => section.id));

    function activateSection(sectionId) {
        const selectedId = sectionIds.has(sectionId) ? sectionId : "dashboard";

        sections.forEach(section => {
            section.hidden = section.id !== selectedId;
        });

        navLinks.forEach(link => {
            const selected = link.dataset.section === selectedId;
            link.classList.toggle("active", selected);
            if (selected) {
                link.setAttribute("aria-current", "page");
            } else {
                link.removeAttribute("aria-current");
            }
        });

        const selectedLink = navLinks.find(
            link => link.dataset.section === selectedId
        );
        if (selectedLink) {
            document.getElementById("pageTitle").textContent =
                selectedLink.dataset.title;
            document.getElementById("pageSubtitle").textContent =
                selectedLink.dataset.subtitle;
        }
    }

    function syncSectionFromHash() {
        const requestedId = window.location.hash.slice(1);
        const selectedId = sectionIds.has(requestedId)
            ? requestedId
            : "dashboard";
        activateSection(selectedId);

        if (window.location.hash !== `#${selectedId}`) {
            window.history.replaceState(null, "", `#${selectedId}`);
        }
    }

    window.addEventListener("hashchange", syncSectionFromHash);
    syncSectionFromHash();

    function setText(id, value) {
        document.getElementById(id).textContent = value ?? 0;
    }

    function addCell(row, value) {
        const cell = document.createElement("td");
        cell.textContent = value ?? "-";
        row.appendChild(cell);
    }

    function showTableMessage(body, columnCount, text) {
        body.replaceChildren();
        const row = body.insertRow();
        const cell = row.insertCell();
        cell.colSpan = columnCount;
        cell.textContent = text;
    }

    function renderScanRows(body, scans, emptyMessage) {
        body.replaceChildren();
        if (!scans.length) {
            showTableMessage(body, 4, emptyMessage);
            return;
        }

        scans.forEach(scan => {
            const row = body.insertRow();
            addCell(row, scan.project_name);
            addCell(row, scan.scan_type);
            addCell(row, scan.status);
            addCell(row, scan.total_findings);
        });
    }

    function renderFindings(findings) {
        const body = document.getElementById("recentFindings");
        body.replaceChildren();
        if (!findings.length) {
            showTableMessage(body, 4, "No security findings recorded.");
            return;
        }

        findings.forEach(finding => {
            const row = body.insertRow();
            addCell(row, finding.title);
            addCell(row, finding.severity);
            addCell(row, finding.tool_name);
            addCell(row, finding.status);
        });
    }

    function appendText(parent, tagName, text, className) {
        const element = document.createElement(tagName);
        element.textContent = text ?? "-";
        if (className) {
            element.className = className;
        }
        parent.appendChild(element);
        return element;
    }

    function renderScannerResults(scanners) {
        const container = document.getElementById("scannerResults");
        container.replaceChildren();

        scanners.forEach(scanner => {
            const card = document.createElement("article");
            card.className = "panel scanner-card";

            const heading = document.createElement("div");
            heading.className = "scanner-heading";
            appendText(heading, "h2", scanner.name);

            const statusClass = scanner.status === "passed"
                ? "status-passed"
                : scanner.status === "failed"
                    ? "status-failed"
                    : "status-unavailable";
            appendText(
                heading,
                "span",
                scanner.status,
                `status-badge ${statusClass}`
            );
            card.appendChild(heading);

            if (scanner.version) {
                appendText(card, "p", `Version: ${scanner.version}`, "muted");
            }
            if (scanner.report_modified_at) {
                appendText(
                    card,
                    "p",
                    `Report file updated: ${scanner.report_modified_at}`,
                    "muted small"
                );
            }
            if (scanner.message) {
                appendText(card, "p", scanner.message, "muted");
            }

            if (scanner.available) {
                const counts = document.createElement("div");
                counts.className = "scanner-severity";
                ["critical", "high", "medium", "low", "unknown"].forEach(
                    severity => {
                        const count = scanner.severity_counts[severity] ?? 0;
                        appendText(
                            counts,
                            "span",
                            `${severity}: ${count}`,
                            `severity-${severity}`
                        );
                    }
                );
                card.appendChild(counts);

                if (scanner.findings.length) {
                    const tableWrap = document.createElement("div");
                    tableWrap.className = "table-wrap";
                    const table = document.createElement("table");
                    const thead = table.createTHead();
                    const headerRow = thead.insertRow();
                    ["Finding", "Severity", "Location"].forEach(title => {
                        appendText(headerRow, "th", title);
                    });
                    const body = table.createTBody();
                    scanner.findings.forEach(finding => {
                        const row = body.insertRow();
                        addCell(row, finding.title);
                        addCell(row, finding.severity);
                        const location = finding.line
                            ? `${finding.location}:${finding.line}`
                            : finding.location;
                        addCell(row, location);
                    });
                    tableWrap.appendChild(table);
                    card.appendChild(tableWrap);
                } else {
                    appendText(card, "p", "No findings in this report.", "muted");
                }
            }

            container.appendChild(card);
        });
    }

    function renderReportsUnavailable(reason) {
        renderScannerResults(
            ["Bandit", "Semgrep", "pip-audit", "Trivy"].map(name => ({
                name,
                available: false,
                status: "unavailable",
                message: reason,
                report_modified_at: null,
                version: null,
                severity_counts: {},
                findings: []
            }))
        );
        const pipeline = {
            jenkins_status: "unavailable",
            jenkins_message: "Jenkins build data is not connected.",
            stages: [],
            security_gate: {
                available: false,
                status: "unavailable"
            }
        };
        renderPipeline(pipeline);
        renderProjectInfo({
            repository_url: "https://github.com/suman848/Automated-DevSecOps",
            branch: "main",
            branch_source: "repository default; active runtime branch is not exposed",
            python_version: "Unavailable",
            docker: {
                image_definition: "python:3.12-alpine3.23 (Dockerfile)",
                daemon_status: "unavailable from the Flask application"
            },
            trivy: {
                version: null,
                report_available: false
            }
        }, pipeline);
    }

    function renderPipeline(pipeline) {
        document.getElementById("jenkinsStatus").textContent =
            pipeline.jenkins_status === "unavailable"
                ? "Unavailable"
                : pipeline.jenkins_status;
        document.getElementById("jenkinsMessage").textContent =
            pipeline.jenkins_message ?? "";

        const gate = pipeline.security_gate;
        document.getElementById("gateStatus").textContent =
            gate.available
                ? `${gate.status} (local security-gate report)`
                : "Unavailable";

        const body = document.getElementById("pipelineStages");
        body.replaceChildren();
        pipeline.stages.forEach(stage => {
            const row = body.insertRow();
            addCell(row, stage.name);
            addCell(row, stage.status);
        });
    }

    function renderProjectInfo(project, pipeline) {
        document.getElementById("projectRepository").textContent =
            project.repository_url;
        document.getElementById("projectBranch").textContent = project.branch;
        document.getElementById("projectBranchSource").textContent =
            `Branch source: ${project.branch_source}`;
        document.getElementById("projectPython").textContent =
            project.python_version;
        document.getElementById("projectJenkins").textContent =
            pipeline.jenkins_message;
        document.getElementById("projectDocker").textContent =
            `${project.docker.image_definition}; ${project.docker.daemon_status}`;
        document.getElementById("projectTrivy").textContent =
            project.trivy.report_available
                ? `${project.trivy.version ?? "Version unavailable"} (report available)`
                : "Unavailable (no Trivy report)";
    }

    async function loadDashboard() {
        try {
            const [
                summaryResponse,
                findingsResponse,
                userResponse,
                scansResponse
            ] = await Promise.all([
                fetch("/api/dashboard/summary", { headers }),
                fetch("/api/dashboard/findings", { headers }),
                fetch("/api/auth/me", { headers }),
                fetch("/api/scans/", { headers })
            ]);
            const responses = [
                summaryResponse,
                findingsResponse,
                userResponse,
                scansResponse
            ];

            if (responses.some(response => response.status === 401)) {
                sessionStorage.clear();
                window.location.replace("/login");
                return;
            }

            if (
                !summaryResponse.ok ||
                !findingsResponse.ok ||
                !userResponse.ok ||
                !scansResponse.ok
            ) {
                throw new Error("Unable to load dashboard data.");
            }

            const [summaryData, findingsData, userData, scansData] = await Promise.all([
                summaryResponse.json(),
                findingsResponse.json(),
                userResponse.json(),
                scansResponse.json()
            ]);
            const summary = summaryData.summary;
            const severity = summaryData.severity_distribution;

            setText("totalScans", summary.total_scans);
            setText("completedScans", summary.completed_scans);
            setText("runningScans", summary.running_scans);
            setText("totalFindings", summary.total_findings);
            setText("criticalCount", severity.critical);
            setText("highCount", severity.high);
            setText("mediumCount", severity.medium);
            setText("lowCount", severity.low);

            document.getElementById("welcomeUser").textContent =
                `${userData.user.username} (${userData.user.role})`;
            const canStartScans = ["admin", "analyst"].includes(
                userData.user.role
            );
            document.getElementById("startScanForm").hidden = !canStartScans;
            document.getElementById("scanPermissionMessage").hidden =
                canStartScans;

            renderScanRows(
                document.getElementById("recentScans"),
                summaryData.recent_scans,
                "No scan records found."
            );
            renderScanRows(
                document.getElementById("scanRecords"),
                scansData.scans,
                "No scan records found."
            );
            renderFindings(findingsData.findings);

            try {
                const reportsResponse = await fetch("/api/dashboard/reports", { headers });
                if (reportsResponse.status === 401) {
                    sessionStorage.clear();
                    window.location.replace("/login");
                    return;
                }
                if (!reportsResponse.ok) {
                    throw new Error("Scanner report data is unavailable.");
                }
                const reportsData = await reportsResponse.json();
                renderScannerResults(reportsData.scanners);
                renderPipeline(reportsData.pipeline);
                renderProjectInfo(reportsData.project, reportsData.pipeline);
            } catch (error) {
                renderReportsUnavailable(error.message);
            }

            message.textContent = "";
        } catch (error) {
            message.textContent = error.message;
        }
    }

    document.getElementById("startScanForm").addEventListener(
        "submit",
        async event => {
            event.preventDefault();
            const form = event.currentTarget;
            const button = document.getElementById("startScanButton");
            const status = document.getElementById("scanExecutionMessage");
            button.disabled = true;
            status.textContent = "Scan is running. Please wait...";

            try {
                const response = await fetch("/api/scans/start", {
                    method: "POST",
                    headers: {
                        ...headers,
                        "Content-Type": "application/json"
                    },
                    body: JSON.stringify({
                        project_name: document.getElementById(
                            "scanProjectName"
                        ).value,
                        scan_type: document.getElementById("scanType").value
                    })
                });
                const data = await response.json();

                if (response.status === 401) {
                    sessionStorage.clear();
                    window.location.replace("/login");
                    return;
                }
                if (!response.ok) {
                    throw new Error(data.error || "Unable to start scan.");
                }

                const scannerSummary = (data.scanner_results || [])
                    .map(scanner =>
                        `${scanner.scanner}: ${scanner.success ? "completed" : "failed"}`
                    )
                    .join("; ");
                const errors = (data.errors || []).join(" ");
                status.textContent = [
                    `Scan ${data.scan.id} ${data.scan.status}.`,
                    `${data.scan.total_findings} finding(s) recorded.`,
                    scannerSummary,
                    errors
                ].filter(Boolean).join(" ");
                await loadDashboard();
            } catch (error) {
                status.textContent = error.message;
            } finally {
                button.disabled = false;
            }
        }
    );

    document.getElementById("logoutButton").addEventListener("click", () => {
        sessionStorage.clear();
        window.location.replace("/login");
    });

    loadDashboard();
}
