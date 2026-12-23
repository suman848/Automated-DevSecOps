import click
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db
from app.models import AuditLog, User


def register_cli_commands(app):
    @app.cli.command("bootstrap-role")
    @click.option("--username", required=True, help="Existing account username.")
    @click.option(
        "--role",
        required=True,
        type=click.Choice(("admin", "analyst"), case_sensitive=False),
        help="Role to assign."
    )
    def bootstrap_role(username, role):
        user = User.query.filter_by(username=username).first()
        if not user:
            raise click.ClickException(f"User {username!r} does not exist.")
        if not user.is_active:
            raise click.ClickException(f"User {username!r} is inactive.")

        role = role.lower()
        if not click.confirm(
            f"Promote {username!r} from {user.role!r} to {role!r}?",
            default=False
        ):
            raise click.Abort()

        previous_role = user.role
        if previous_role == role:
            click.echo(f"User {username!r} already has the {role!r} role.")
            return

        user.role = role
        db.session.add(AuditLog(
            user_id=None,
            action="USER_ROLE_CHANGED",
            details=(
                f"Local CLI changed role for user {username!r} "
                f"(id={user.id}) from {previous_role!r} to {role!r}."
            )
        ))

        try:
            db.session.commit()
        except SQLAlchemyError as error:
            db.session.rollback()
            raise click.ClickException(
                "Unable to update the user role; the transaction was rolled back."
            ) from error

        click.echo(f"User {username!r} promoted to {role!r}.")
