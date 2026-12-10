"""Test Phase F workspace authorization mapping integrity.

Run only against the isolated memoryshield_test database.

All test data is rolled back. No permanent records are created.
"""

from __future__ import annotations

import os
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError


def expect_integrity_error(
    connection,
    statement,
    parameters,
    expected_sqlstate: str,
    label: str,
) -> None:
    """Execute a forbidden insert and roll back its savepoint."""

    try:
        with connection.begin_nested():
            connection.execute(
                text(statement),
                parameters,
            )
    except IntegrityError as exc:
        actual_sqlstate = exc.orig.sqlstate

        assert actual_sqlstate == expected_sqlstate, (
            f"{label}: expected {expected_sqlstate}, received {actual_sqlstate}"
        )

        print(f"PASS: {label} ({actual_sqlstate})")
    else:
        raise AssertionError(f"{label}: invalid record was accepted")


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")

    url = os.environ["TEST_DATABASE_URL"]
    parsed = make_url(url)

    if parsed.database != "memoryshield_test" or parsed.port != 5434:
        raise RuntimeError("ISOLATED_TEST_DATABASE_REQUIRED")

    engine = create_engine(url)

    try:
        with engine.connect() as connection:
            transaction = connection.begin()

            try:
                actual_db = connection.scalar(text("SELECT current_database()"))

                assert actual_db == "memoryshield_test"
                print("PASS: Isolated test database confirmed")

                before_count = connection.scalar(
                    text("""
                        SELECT COUNT(*)
                        FROM memory_agent_workspace_grants
                    """)
                )

                nonexistent_workspace = f"phase-f-missing-{uuid4().hex}"

                expect_integrity_error(
                    connection,
                    """
                    INSERT INTO memory_agent_workspace_grants
                        (role_name, workspace_id)
                    VALUES (:role, :workspace)
                    """,
                    {
                        "role": "phase_f_test_agent",
                        "workspace": nonexistent_workspace,
                    },
                    "23503",
                    "Unknown workspace rejected",
                )

                workspace_id = connection.scalar(
                    text("""
                        SELECT id
                        FROM memory_workspaces
                        ORDER BY id
                        LIMIT 1
                    """)
                )

                if workspace_id is None:
                    # Create a temporary workspace inside the
                    # outer transaction to exercise the constraint.
                    workspace_id = str(uuid4())
                    workspace_key = f"phase-f-grant-test-{uuid4().hex}"

                    connection.execute(
                        text("""
                            INSERT INTO memory_workspaces
                                (id, workspace_key, revision)
                            VALUES
                                (:id, :workspace_key, 0)
                        """),
                        {
                            "id": workspace_id,
                            "workspace_key": workspace_key,
                        },
                    )

                expect_integrity_error(
                    connection,
                    """
                    INSERT INTO memory_agent_workspace_grants
                        (role_name, workspace_id)
                    VALUES (:role, :workspace)
                    """,
                    {
                        "role": "memoryshield_api",
                        "workspace": workspace_id,
                    },
                    "23514",
                    "Shared API identity rejected",
                )

                after_count = connection.scalar(
                    text("""
                        SELECT COUNT(*)
                        FROM memory_agent_workspace_grants
                    """)
                )

                assert after_count == before_count

                print("PASS: Invalid grants were not stored")

            finally:
                # Always discard any temporary workspace or
                # other test changes, even if assertions fail.
                transaction.rollback()

        print("\nPASS: Workspace grant integrity checks")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
