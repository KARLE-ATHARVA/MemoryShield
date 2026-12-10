"""Regression test for the restricted Phase F API role.

Run only against the isolated memoryshield_test database.

This test verifies the pre-grant privilege baseline.
It does not certify workspace isolation or production readiness.
"""

from __future__ import annotations

import os

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.database.phase_f_api_policy import (
    inspect_agent_privilege_contract,
)

ROLE = "memoryshield_api"


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")

    database_url = os.environ["TEST_DATABASE_URL"]
    parsed = make_url(database_url)

    if parsed.database != "memoryshield_test" or parsed.port != 5434:
        raise RuntimeError("ISOLATED_TEST_DATABASE_REQUIRED")

    engine = create_engine(database_url)

    try:
        with engine.connect() as connection, connection.begin():
            assert (
                connection.scalar(text("SELECT current_database()"))
                == "memoryshield_test"
            )

            role = (
                connection.execute(
                    text("""
                        SELECT
                            rolcanlogin,
                            rolsuper,
                            rolcreatedb,
                            rolcreaterole,
                            rolreplication,
                            rolbypassrls
                        FROM pg_roles
                        WHERE rolname = :role
                    """),
                    {"role": ROLE},
                )
                .mappings()
                .one()
            )

            assert role["rolcanlogin"]
            assert not role["rolsuper"]
            assert not role["rolcreatedb"]
            assert not role["rolcreaterole"]
            assert not role["rolreplication"]
            assert not role["rolbypassrls"]

            print("PASS: Restricted PostgreSQL role attributes")

            assert not connection.scalar(
                text("""
                        SELECT has_schema_privilege(
                            :role, 'public', 'CREATE'
                        )
                    """),
                {"role": ROLE},
            )

            print("PASS: Schema CREATE denied")

            memberships = (
                connection.execute(
                    text("""
                        SELECT rolname
                        FROM pg_roles
                        WHERE rolname <> :role
                          AND pg_has_role(:role, oid, 'MEMBER')
                    """),
                    {"role": ROLE},
                )
                .scalars()
                .all()
            )

            assert not memberships, memberships

            print("PASS: No additional role memberships")

            # This role change applies only to this transaction.
            connection.execute(text("SET LOCAL ROLE memoryshield_api"))

            assert connection.scalar(text("SELECT current_user")) == ROLE

            with Session(
                bind=connection,
                join_transaction_mode="rollback_only",
            ) as session:
                report = inspect_agent_privilege_contract(
                    session,
                    expected_role=ROLE,
                )

                assert report.protected_boundary_intact, report.forbidden_permissions
                assert not report.forbidden_permissions

                # This is the expected state BEFORE grants.
                assert not report.operational_access_complete
                assert report.missing_permissions

                print("PASS: No forbidden recovery privileges")
                print("PASS: Pre-grant API privilege baseline")
                print(
                    "Missing operational privileges:",
                    len(report.missing_permissions),
                )

            print("\nPASS: Phase F API baseline regression test")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
