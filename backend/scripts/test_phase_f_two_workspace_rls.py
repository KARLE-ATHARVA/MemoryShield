"""Test identity-bound workspace grant RLS.

Creates two PostgreSQL roles and two workspaces within one
transaction. Always rolls back all test changes.

Requires the isolated Phase F PostgreSQL test database.
"""

from __future__ import annotations

import os
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")

    url = os.environ["TEST_DATABASE_URL"]
    parsed = make_url(url)

    if parsed.database != "memoryshield_test" or parsed.port != 5434:
        raise RuntimeError("ISOLATED_DATABASE_REQUIRED")

    suffix = uuid4().hex[:12]
    role_a = f"ms_f6_a_{suffix}"
    role_b = f"ms_f6_b_{suffix}"

    workspace_a = str(uuid4())
    workspace_b = str(uuid4())

    engine = create_engine(url)

    try:
        with engine.connect() as conn:
            transaction = conn.begin()

            try:
                assert (
                    conn.scalar(text("SELECT current_database()"))
                    == "memoryshield_test"
                )

                assert conn.scalar(
                    text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
                ), "Administrative test connection required"

                print("PASS: Isolated administrative connection")

                # All identifiers are internally generated and
                # restricted to letters, digits and underscores.
                for role in (role_a, role_b):
                    conn.execute(
                        text(
                            f"CREATE ROLE {role} "
                            "NOLOGIN NOSUPERUSER NOCREATEDB "
                            "NOCREATEROLE NOREPLICATION "
                            "NOBYPASSRLS NOINHERIT"
                        )
                    )

                    conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))

                    conn.execute(
                        text(
                            "GRANT SELECT ON "
                            "public.memory_agent_workspace_grants "
                            f"TO {role}"
                        )
                    )

                print("PASS: Two restricted test identities created")

                for role, workspace_id in (
                    (role_a, workspace_a),
                    (role_b, workspace_b),
                ):
                    conn.execute(
                        text(
                            """
                            INSERT INTO public.memory_workspaces
                                (id, workspace_key, revision, created_at)
                            VALUES (
                                :id,
                                :workspace_key,
                                0,
                                CURRENT_TIMESTAMP
                            )
                            """
                        ),
                        {
                            "id": workspace_id,
                            "workspace_key": f"phase-f-{role}",
                        },
                    )

                    conn.execute(
                        text(
                            """
                            INSERT INTO
                                public.memory_agent_workspace_grants
                                (role_name, workspace_id)
                            VALUES (:role, :workspace_id)
                            """
                        ),
                        {
                            "role": role,
                            "workspace_id": workspace_id,
                        },
                    )

                print("PASS: Two isolated authorization mappings created")

                for role, own_workspace, other_workspace in (
                    (role_a, workspace_a, workspace_b),
                    (role_b, workspace_b, workspace_a),
                ):
                    # Only the effective role changes.
                    # The administrative session remains the owner
                    # of the enclosing test transaction.
                    conn.execute(text(f"SET LOCAL ROLE {role}"))

                    assert conn.scalar(text("SELECT current_user")) == role

                    visible = (
                        conn.execute(
                            text(
                                """
                            SELECT workspace_id
                            FROM public.memory_agent_workspace_grants
                            ORDER BY workspace_id
                            """
                            )
                        )
                        .scalars()
                        .all()
                    )

                    assert visible == [own_workspace], (
                        f"{role}: unexpected mappings {visible}"
                    )

                    assert other_workspace not in visible

                    print(f"PASS: {role} sees only its own workspace")

                    # Return to the administrative identity before
                    # testing the next role.
                    conn.execute(text("RESET ROLE"))

                print("PASS: Cross-workspace mapping reads blocked")

            finally:
                # Roles, workspaces, mappings, and grants are
                # all part of this PostgreSQL transaction.
                transaction.rollback()

        print("PASS: Test changes rolled back")
        print("\nPASS: Two-workspace RLS isolation test")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
