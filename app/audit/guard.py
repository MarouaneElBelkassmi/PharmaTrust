"""The audit table is append-only in the database itself (improvements 3.3).

The hash chain, signed checkpoints and external anchor DETECT a modified or deleted row; these
triggers PREVENT it for every database account that cannot change the schema (the application's
own account included). An account with owner rights can still drop them, which is why detection
stays in place and why, on PostgreSQL, the application should run with an account that has no
DDL, UPDATE or DELETE rights on this table (deploy/postgres/roles.sql).
"""

from sqlalchemy import text
from sqlalchemy.engine import Engine

MESSAGE = "audit log is append-only"

_SQLITE = [
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events "
    f"BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events "
    f"BEGIN SELECT RAISE(ABORT, '{MESSAGE}'); END",
]
_POSTGRES = [
    "CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger AS $$ "
    f"BEGIN RAISE EXCEPTION '{MESSAGE}'; END $$ LANGUAGE plpgsql",
    "DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events",
    "CREATE TRIGGER audit_events_no_change BEFORE UPDATE OR DELETE ON audit_events "
    "FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()",
    "DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events",
    "CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit_events "
    "FOR EACH STATEMENT EXECUTE FUNCTION audit_events_append_only()",
]


def _postgres_guard_present(engine: Engine) -> bool:
    with engine.connect() as connection:
        found = connection.execute(
            text(
                "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'audit_events'::regclass "
                "AND tgname IN ('audit_events_no_change', 'audit_events_no_truncate') "
                "AND tgenabled <> 'D'"
            )
        ).scalar_one()
    return found == 2


def install_append_only_guard(engine: Engine) -> None:
    """Idempotent. On PostgreSQL an account without DDL rights (deploy/postgres/roles.sql)
    starts normally when the owner has already installed the guard."""
    if engine.dialect.name == "postgresql" and _postgres_guard_present(engine):
        return
    statements = {"sqlite": _SQLITE, "postgresql": _POSTGRES}.get(engine.dialect.name)
    if statements is None:
        raise RuntimeError(
            f"no append-only guard for {engine.dialect.name}: use SQLite or PostgreSQL"
        )
    with engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))


def drop_append_only_guard(engine: Engine) -> None:
    """What an account with owner rights can do. Used by tests that prove detection still works."""
    with engine.begin() as connection:
        if engine.dialect.name == "sqlite":
            connection.execute(text("DROP TRIGGER IF EXISTS audit_events_no_update"))
            connection.execute(text("DROP TRIGGER IF EXISTS audit_events_no_delete"))
        else:
            connection.execute(
                text("DROP TRIGGER IF EXISTS audit_events_no_change ON audit_events")
            )
            connection.execute(
                text("DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events")
            )
