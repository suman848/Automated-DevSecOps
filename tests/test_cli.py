from app.extensions import db
from app.models import AuditLog, User


def test_bootstrap_role_promotes_active_user_and_audits_change(
    app, create_user
):
    create_user("analyst1", "analyst@example.com")
    runner = app.test_cli_runner()

    result = runner.invoke(
        args=[
            "bootstrap-role",
            "--username", "analyst1",
            "--role", "analyst"
        ],
        input="y\n"
    )

    assert result.exit_code == 0
    with app.app_context():
        user = User.query.filter_by(username="analyst1").one()
        audit = AuditLog.query.filter_by(action="USER_ROLE_CHANGED").one()
        assert user.role == "analyst"
        assert audit.user_id is None
        assert "analyst1" in audit.details
        assert "'viewer' to 'analyst'" in audit.details


def test_bootstrap_role_rejects_nonexistent_user(app):
    result = app.test_cli_runner().invoke(
        args=[
            "bootstrap-role",
            "--username", "missing",
            "--role", "admin"
        ]
    )

    assert result.exit_code != 0
    assert "does not exist" in result.output


def test_bootstrap_role_rejects_inactive_user(app, create_user):
    create_user("inactive1", "inactive@example.com")
    with app.app_context():
        user = User.query.filter_by(username="inactive1").one()
        user.is_active = False
        db.session.commit()

    result = app.test_cli_runner().invoke(
        args=[
            "bootstrap-role",
            "--username", "inactive1",
            "--role", "admin"
        ],
        input="y\n"
    )

    assert result.exit_code != 0
    assert "is inactive" in result.output


def test_bootstrap_role_rejects_invalid_role(app, create_user):
    create_user("viewer1", "viewer@example.com")
    result = app.test_cli_runner().invoke(
        args=[
            "bootstrap-role",
            "--username", "viewer1",
            "--role", "viewer"
        ],
        input="y\n"
    )

    assert result.exit_code != 0
    assert "Invalid value" in result.output


def test_bootstrap_role_requires_confirmation(app, create_user):
    create_user("viewer1", "viewer@example.com")
    result = app.test_cli_runner().invoke(
        args=[
            "bootstrap-role",
            "--username", "viewer1",
            "--role", "admin"
        ],
        input="n\n"
    )

    assert result.exit_code != 0
    with app.app_context():
        user = User.query.filter_by(username="viewer1").one()
        assert user.role == "viewer"
        assert AuditLog.query.filter_by(action="USER_ROLE_CHANGED").count() == 0
