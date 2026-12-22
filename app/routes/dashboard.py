
from flask import Blueprint, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from sqlalchemy import func

from app.extensions import db
from app.models import User, Scan, Finding

dashboard_bp = Blueprint("dashboard", __name__)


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
