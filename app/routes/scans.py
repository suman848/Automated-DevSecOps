
from datetime import datetime, timezone

from flask import Blueprint, current_app, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import User, Scan, Finding, AuditLog
from app.services.security_service import run_security_scan

scans_bp = Blueprint("scans", __name__)

ALLOWED_SCAN_TYPES = {
    "SAST",
    "SEMGREP",
    "SCA",
    "FULL"
}

ALLOWED_SEVERITIES = {
    "critical",
    "high",
    "medium",
    "low"
}

SCANNER_SEVERITIES = ALLOWED_SEVERITIES | {"unknown"}

ALLOWED_STATUSES = {
    "completed",
    "failed"
}


def get_current_user():
    user_id = int(get_jwt_identity())
    return db.session.get(User, user_id)


def can_manage_scans(user):
    return user.role in {"admin", "analyst"}


def get_accessible_scan(scan_id, user):
    query = Scan.query.filter_by(id=scan_id)

    if user.role != "admin":
        query = query.filter_by(user_id=user.id)

    return query.first()


def update_scan_counts(scan):
    findings = Finding.query.filter_by(scan_id=scan.id).all()

    scan.total_findings = len(findings)
    scan.critical_count = sum(
        1 for item in findings if item.severity.lower() == "critical"
    )
    scan.high_count = sum(
        1 for item in findings if item.severity.lower() == "high"
    )
    scan.medium_count = sum(
        1 for item in findings if item.severity.lower() == "medium"
    )
    scan.low_count = sum(
        1 for item in findings if item.severity.lower() == "low"
    )


def record_activity(user_id, action, details):
    log = AuditLog(
        user_id=user_id,
        action=action,
        details=details,
        ip_address=request.remote_addr
    )
    db.session.add(log)


def validate_scan_request(data):
    if not isinstance(data, dict):
        return None, "A JSON object is required."

    project_name = data.get("project_name")
    if not isinstance(project_name, str) or not project_name.strip():
        return None, "Project name is required."
    project_name = project_name.strip()
    if len(project_name) > 150:
        return None, "Project name cannot exceed 150 characters."

    repository_url = data.get("repository_url")
    if repository_url is None:
        repository_url = ""
    if not isinstance(repository_url, str):
        return None, "Repository URL must be a string."
    repository_url = repository_url.strip()
    if len(repository_url) > 500:
        return None, "Repository URL cannot exceed 500 characters."

    scan_type = data.get("scan_type")
    if not isinstance(scan_type, str) or not scan_type.strip():
        return None, "Scan type is required."
    scan_type = scan_type.upper().strip()
    if scan_type not in ALLOWED_SCAN_TYPES:
        return None, "Invalid scan type."

    return {
        "project_name": project_name,
        "repository_url": repository_url or None,
        "scan_type": scan_type
    }, None


def build_scanner_finding(scan_id, data):
    if not isinstance(data, dict):
        raise ValueError("Scanner returned a finding that is not an object.")

    title = data.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Finding title is missing.")
    title = title.strip()
    if len(title) > 250:
        raise ValueError("Finding title exceeds 250 characters.")

    severity = data.get("severity")
    if not isinstance(severity, str):
        raise ValueError(f"Finding {title!r} has no valid severity.")
    severity = severity.lower().strip()
    if severity not in SCANNER_SEVERITIES:
        raise ValueError(f"Finding {title!r} has unsupported severity.")

    string_fields = {
        "description": None,
        "category": 100,
        "file_path": 500,
        "tool_name": 100,
        "cve_id": 50
    }
    values = {}
    for field, max_length in string_fields.items():
        value = data.get(field)
        if value is not None and not isinstance(value, str):
            raise ValueError(f"Finding {title!r} has invalid {field}.")
        if max_length and value is not None and len(value) > max_length:
            raise ValueError(f"Finding {title!r} has an oversized {field}.")
        values[field] = value

    line_number = data.get("line_number")
    if line_number is not None and (
        not isinstance(line_number, int)
        or isinstance(line_number, bool)
        or line_number < 1
    ):
        raise ValueError(f"Finding {title!r} has an invalid line number.")

    return Finding(
        title=title,
        description=values["description"],
        severity=severity,
        category=values["category"],
        file_path=values["file_path"],
        line_number=line_number,
        tool_name=values["tool_name"],
        cve_id=values["cve_id"],
        scan_id=scan_id
    )


def finish_scan_execution(scan, user, response_status):
    try:
        result = run_security_scan(scan.scan_type)
    except Exception as error:
        current_app.logger.exception(
            "Scan execution raised an unexpected exception for scan %s.",
            scan.id
        )
        result = {
            "success": False,
            "error": (
                f"Scan execution raised {type(error).__name__}: {error}"
            ),
            "findings": [],
            "scanner_results": []
        }

    execution_errors = []
    if not isinstance(result, dict):
        result = {}
        execution_errors.append("Scanner service returned an invalid result.")

    if result.get("success") is not True:
        result_error = result.get("error")
        if isinstance(result_error, str) and result_error:
            execution_errors.append(result_error)
        else:
            execution_errors.append("One or more scanners did not complete.")

    scanner_results = result.get("scanner_results")
    if not isinstance(scanner_results, list):
        scanner_results = []
        execution_errors.append("Scanner service returned invalid scanner results.")
    elif not scanner_results:
        execution_errors.append("Scanner service ran no scanners.")

    public_scanner_results = []
    for scanner_result in scanner_results:
        if not isinstance(scanner_result, dict):
            execution_errors.append("Scanner service returned an invalid scanner entry.")
            continue
        scanner_success = scanner_result.get("success") is True
        scanner_error = scanner_result.get("error")
        if not scanner_success:
            if isinstance(scanner_error, str) and scanner_error:
                execution_errors.append(scanner_error)
            elif result.get("success") is True:
                execution_errors.append(
                    f"{scanner_result.get('scanner', 'Scanner')} did not complete."
                )
        public_scanner_results.append({
            "scanner": scanner_result.get("scanner", "Unknown scanner"),
            "success": scanner_success,
            "total_findings": scanner_result.get("total_findings", 0),
            "error": scanner_error if isinstance(scanner_error, str) else None
        })

    execution_success = (
        result.get("success") is True
        and len(public_scanner_results) == len(scanner_results)
        and all(item["success"] for item in public_scanner_results)
    )

    raw_findings = result.get("findings")
    findings = []
    if not isinstance(raw_findings, list):
        execution_success = False
        execution_errors.append("Scanner service returned an invalid findings list.")
    else:
        for finding_data in raw_findings:
            try:
                findings.append(build_scanner_finding(scan.id, finding_data))
            except ValueError as error:
                execution_success = False
                execution_errors.append(str(error))

    if execution_errors:
        execution_success = False

    try:
        db.session.add_all(findings)
        db.session.flush()

        scan.status = "completed" if execution_success else "failed"
        scan.completed_at = datetime.now(timezone.utc)
        update_scan_counts(scan)

        record_activity(
            user.id,
            "SCAN_COMPLETED" if execution_success else "SCAN_FAILED",
            (
                f"Scan {scan.id} execution {scan.status}; "
                f"{scan.total_findings} finding(s) persisted."
            )
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception(
            "Unable to persist results for scan %s.",
            scan.id
        )
        try:
            failed_scan = db.session.get(Scan, scan.id)
            if failed_scan:
                failed_scan.status = "failed"
                failed_scan.completed_at = datetime.now(timezone.utc)
                record_activity(
                    user.id,
                    "SCAN_FAILED",
                    f"Scan {scan.id} results could not be persisted."
                )
                db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            current_app.logger.exception(
                "Unable to mark scan %s failed after a persistence error.",
                scan.id
            )
        return jsonify({
            "error": "Unable to persist scan results.",
            "scan_id": scan.id
        }), 500

    return jsonify({
        "message": "Scan execution finished.",
        "scan": scan.to_dict(),
        "execution_success": execution_success,
        "scanner_results": public_scanner_results,
        "errors": execution_errors
    }), response_status


@scans_bp.route("/", methods=["POST"])
@jwt_required()
def create_scan():
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    if not can_manage_scans(user):
        return jsonify({
            "error": "Only administrators and analysts can create scans."
        }), 403

    scan_request, error = validate_scan_request(
        request.get_json(silent=True)
    )
    if error == "Invalid scan type.":
        return jsonify({
            "error": "Invalid scan type.",
            "allowed_types": sorted(ALLOWED_SCAN_TYPES)
        }), 400
    if error:
        return jsonify({"error": error}), 400

    scan = Scan(
        project_name=scan_request["project_name"],
        repository_url=scan_request["repository_url"],
        scan_type=scan_request["scan_type"],
        status="pending",
        user_id=user.id
    )

    try:
        db.session.add(scan)
        db.session.flush()

        record_activity(
            user.id,
            "SCAN_CREATED",
            f"Created {scan.scan_type} scan for {scan.project_name}."
        )

        db.session.commit()

    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Unable to create a scan record.")
        return jsonify({"error": "Unable to create scan."}), 500

    return jsonify({
        "message": "Scan record created successfully.",
        "scan": scan.to_dict()
    }), 201


@scans_bp.route("/start", methods=["POST"])
@jwt_required()
def start_scan():
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    if not can_manage_scans(user):
        return jsonify({
            "error": "Only administrators and analysts can start scans."
        }), 403

    scan_request, error = validate_scan_request(
        request.get_json(silent=True)
    )
    if error == "Invalid scan type.":
        return jsonify({
            "error": "Invalid scan type.",
            "allowed_types": sorted(ALLOWED_SCAN_TYPES)
        }), 400
    if error:
        return jsonify({"error": error}), 400

    scan = Scan(
        project_name=scan_request["project_name"],
        repository_url=scan_request["repository_url"],
        scan_type=scan_request["scan_type"],
        status="running",
        started_at=datetime.now(timezone.utc),
        user_id=user.id
    )

    try:
        db.session.add(scan)
        db.session.flush()
        record_activity(
            user.id,
            "SCAN_STARTED",
            (
                f"Started {scan.scan_type} scan {scan.id} "
                f"for {scan.project_name}."
            )
        )
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        current_app.logger.exception("Unable to start a scan.")
        return jsonify({"error": "Unable to start scan."}), 500

    return finish_scan_execution(scan, user, 201)


@scans_bp.route("/", methods=["GET"])
@jwt_required()
def list_scans():
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    query = Scan.query

    if user.role != "admin":
        query = query.filter_by(user_id=user.id)

    scans = query.order_by(
        Scan.created_at.desc()
    ).all()

    return jsonify({
        "total_scans": len(scans),
        "scans": [scan.to_dict() for scan in scans]
    }), 200


@scans_bp.route("/<int:scan_id>", methods=["GET"])
@jwt_required()
def get_scan(scan_id):
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    scan = get_accessible_scan(scan_id, user)

    if not scan:
        return jsonify({"error": "Scan not found."}), 404

    return jsonify({
        "scan": scan.to_dict(),
        "findings": [item.to_dict() for item in scan.findings]
    }), 200


@scans_bp.route("/<int:scan_id>/findings", methods=["POST"])
@jwt_required()
def add_finding(scan_id):
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    if not can_manage_scans(user):
        return jsonify({
            "error": "Only administrators and analysts can add findings."
        }), 403

    scan = get_accessible_scan(scan_id, user)

    if not scan:
        return jsonify({"error": "Scan not found."}), 404

    if scan.status != "running":
        return jsonify({
            "error": "Findings can only be added to a running scan."
        }), 409

    data = request.get_json(silent=True) or {}

    title = data.get("title", "").strip()
    severity = data.get("severity", "").lower().strip()

    if not title or not severity:
        return jsonify({
            "error": "Finding title and severity are required."
        }), 400

    if severity not in ALLOWED_SEVERITIES:
        return jsonify({
            "error": "Invalid severity.",
            "allowed_severities": sorted(ALLOWED_SEVERITIES)
        }), 400

    line_number = data.get("line_number")

    if line_number is not None:
        if not isinstance(line_number, int) or isinstance(line_number, bool) or line_number < 1:
            return jsonify({
                "error": "Line number must be a positive integer."
            }), 400

    finding = Finding(
        title=title,
        description=data.get("description"),
        severity=severity,
        category=data.get("category"),
        file_path=data.get("file_path"),
        line_number=line_number,
        tool_name=data.get("tool_name"),
        cve_id=data.get("cve_id"),
        scan_id=scan.id
    )

    try:
        db.session.add(finding)
        db.session.flush()

        update_scan_counts(scan)

        record_activity(
            user.id,
            "FINDING_ADDED",
            f"Added {severity} finding to scan {scan.id}."
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        return jsonify({"error": "Unable to save finding."}), 500

    return jsonify({
        "message": "Vulnerability finding added successfully.",
        "finding": finding.to_dict(),
        "scan": scan.to_dict()
    }), 201


@scans_bp.route("/<int:scan_id>/status", methods=["PATCH"])
@jwt_required()
def update_scan_status(scan_id):
    user = get_current_user()

    if not user or not user.is_active:
        return jsonify({"error": "User not found or inactive."}), 404

    if not can_manage_scans(user):
        return jsonify({
            "error": "Only administrators and analysts can update scans."
        }), 403

    scan = get_accessible_scan(scan_id, user)

    if not scan:
        return jsonify({"error": "Scan not found."}), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "A JSON object is required."}), 400

    new_status = data.get("status")
    if not isinstance(new_status, str):
        return jsonify({
            "error": "Status must be a string.",
            "allowed_statuses": ["running", "completed", "failed"]
        }), 400
    new_status = new_status.lower().strip()

    if scan.status not in {"pending", "running"}:
        return jsonify({
            "error": "This scan has already finished."
        }), 409

    if new_status == "running":
        if scan.status != "pending":
            return jsonify({
                "error": "This scan is already running."
            }), 409
        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)

        try:
            record_activity(
                user.id,
                "SCAN_STARTED",
                f"Started {scan.scan_type} scan {scan.id}."
            )
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            current_app.logger.exception(
                "Unable to start scan %s.",
                scan.id
            )
            return jsonify({"error": "Unable to start scan."}), 500

        return finish_scan_execution(scan, user, 200)

    elif new_status in ALLOWED_STATUSES:
        scan.status = new_status
        scan.completed_at = datetime.now(timezone.utc)
        update_scan_counts(scan)

    else:
        return jsonify({
            "error": "Invalid status.",
            "allowed_statuses": ["running", "completed", "failed"]
        }), 400

    try:
        record_activity(
            user.id,
            "SCAN_STATUS_UPDATED",
            f"Scan {scan.id} status changed to {new_status}."
        )
        db.session.commit()

    except Exception:
        db.session.rollback()
        return jsonify({"error": "Unable to update scan status."}), 500

    return jsonify({
        "message": "Scan status updated successfully.",
        "scan": scan.to_dict()
    }), 200
