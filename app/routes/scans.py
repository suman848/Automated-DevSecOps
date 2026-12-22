
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity

from app.extensions import db
from app.models import User, Scan, Finding, AuditLog

scans_bp = Blueprint("scans", __name__)

ALLOWED_SCAN_TYPES = {
    "SAST",
    "SCA",
    "DAST",
    "CONTAINER",
    "SECRET",
    "SBOM",
    "FULL"
}

ALLOWED_SEVERITIES = {
    "critical",
    "high",
    "medium",
    "low"
}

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

    data = request.get_json(silent=True) or {}

    project_name = data.get("project_name", "").strip()
    repository_url = data.get("repository_url", "").strip()
    scan_type = data.get("scan_type", "").upper().strip()

    if not project_name or not scan_type:
        return jsonify({
            "error": "Project name and scan type are required."
        }), 400

    if scan_type not in ALLOWED_SCAN_TYPES:
        return jsonify({
            "error": "Invalid scan type.",
            "allowed_types": sorted(ALLOWED_SCAN_TYPES)
        }), 400

    scan = Scan(
        project_name=project_name,
        repository_url=repository_url or None,
        scan_type=scan_type,
        status="pending",
        user_id=user.id
    )

    try:
        db.session.add(scan)
        db.session.flush()

        record_activity(
            user.id,
            "SCAN_CREATED",
            f"Created {scan_type} scan for {project_name}."
        )

        db.session.commit()

    except Exception:
        db.session.rollback()
        return jsonify({"error": "Unable to create scan."}), 500

    return jsonify({
        "message": "Scan record created successfully.",
        "scan": scan.to_dict()
    }), 201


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

    data = request.get_json(silent=True) or {}
    new_status = data.get("status", "").lower().strip()

    if scan.status not in {"pending", "running"}:
        return jsonify({
            "error": "This scan has already finished."
        }), 409

    if new_status == "running":
        scan.status = "running"
        if not scan.started_at:
            scan.started_at = datetime.now(timezone.utc)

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
