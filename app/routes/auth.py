
from flask import Blueprint, request, jsonify
from flask_jwt_extended import (
    create_access_token,
    jwt_required,
    get_jwt_identity,
)
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import User, AuditLog

auth_bp = Blueprint("auth", __name__)


def record_activity(user_id, action, details=None):
    """Store important authentication activities."""
    log = AuditLog(
        user_id=user_id,
        action=action,
        details=details,
        ip_address=request.remote_addr
    )
    db.session.add(log)


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not username or not email or not password:
        return jsonify({
            "error": "Username, email and password are required."
        }), 400

    if len(username) < 3:
        return jsonify({
            "error": "Username must contain at least 3 characters."
        }), 400

    if len(password) < 8:
        return jsonify({
            "error": "Password must contain at least 8 characters."
        }), 400

    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({
            "error": "Enter a valid email address."
        }), 400

    existing_user = User.query.filter(
        (User.username == username) | (User.email == email)
    ).first()

    if existing_user:
        return jsonify({
            "error": "Username or email already exists."
        }), 409

    # Public registration always creates a viewer.
    # Admin and analyst roles must be assigned by an administrator.
    user = User(
        username=username,
        email=email,
        role="viewer"
    )
    user.set_password(password)

    try:
        db.session.add(user)
        db.session.flush()

        record_activity(
            user.id,
            "USER_REGISTERED",
            "New user account created."
        )

        db.session.commit()

    except IntegrityError:
        db.session.rollback()
        return jsonify({
            "error": "Username or email already exists."
        }), 409

    return jsonify({
        "message": "Registration successful.",
        "user": user.to_dict()
    }), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({
            "error": "Username and password are required."
        }), 400

    user = User.query.filter_by(username=username).first()

    if not user or not user.check_password(password):
        return jsonify({
            "error": "Invalid username or password."
        }), 401

    if not user.is_active:
        return jsonify({
            "error": "This account is inactive."
        }), 403

    access_token = create_access_token(
        identity=str(user.id),
        additional_claims={"role": user.role}
    )

    record_activity(
        user.id,
        "USER_LOGIN",
        "User logged in successfully."
    )
    db.session.commit()

    return jsonify({
        "message": "Login successful.",
        "access_token": access_token,
        "token_type": "Bearer",
        "user": user.to_dict()
    }), 200


@auth_bp.route("/me", methods=["GET"])
@jwt_required()
def profile():
    user_id = get_jwt_identity()
    user = db.session.get(User, int(user_id))

    if not user or not user.is_active:
        return jsonify({
            "error": "User account not found or inactive."
        }), 404

    return jsonify({
        "user": user.to_dict()
    }), 200
