"""Adversarial workspace RLS test for claims and sources.

Uses two restricted PostgreSQL roles and two workspaces.
All database changes, including role creation, are rolled back.

Run only against the isolated Phase F test database.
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
    roles = (
        f"ms_rls_a_{suffix}",
        f"ms_rls_b_{suffix}",
    )

    workspaces = (str(uuid4()), str(uuid4()))
    claims = (str(uuid4()), str(uuid4()))
    sources = (str(uuid4()), str(uuid4()))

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
                    text("""
                        SELECT rolsuper
                        FROM pg_roles
                        WHERE rolname = current_user
                    """)
                ), "Administrative test connection required"

                print("PASS: Isolated administrative connection")

                # PostgreSQL roles are generated internally.
                # They are not derived from user input.
                for role in roles:
                    conn.execute(
                        text(
                            f"CREATE ROLE {role} "
                            "NOLOGIN NOSUPERUSER NOCREATEDB "
                            "NOCREATEROLE NOREPLICATION "
                            "NOBYPASSRLS NOINHERIT"
                        )
                    )

                    conn.execute(text(f"GRANT USAGE ON SCHEMA public TO {role}"))

                    for table in (
                        "memory_agent_workspace_grants",
                        "claims",
                        "sources",
                    ):
                        conn.execute(text(f"GRANT SELECT ON public.{table} TO {role}"))

                print("PASS: Two restricted identities created")

                # Create independent test data for each workspace.
                for index, role in enumerate(roles):
                    workspace_id = workspaces[index]
                    claim_id = claims[index]
                    source_id = sources[index]

                    conn.execute(
                        text("""
                            INSERT INTO public.memory_workspaces
                                (
                                    id,
                                    workspace_key,
                                    revision,
                                    created_at
                                )
                            VALUES
                                (
                                    :id,
                                    :key,
                                    0,
                                    CURRENT_TIMESTAMP
                                )
                        """),
                        {
                            "id": workspace_id,
                            "key": f"phase-f-{role}",
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO
                                public.memory_agent_workspace_grants
                                (role_name, workspace_id)
                            VALUES (:role, :workspace_id)
                        """),
                        {
                            "role": role,
                            "workspace_id": workspace_id,
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.claims
                                (
                                    id,
                                    workspace_id,
                                    subject_key,
                                    field_key,
                                    created_at
                                )
                            VALUES
                                (
                                    :id,
                                    :workspace_id,
                                    :subject_key,
                                    'isolation_test',
                                    CURRENT_TIMESTAMP
                                )
                        """),
                        {
                            "id": claim_id,
                            "workspace_id": workspace_id,
                            "subject_key": f"phase_f_{role}",
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.sources
                                (
                                    id,
                                    workspace_id,
                                    filename,
                                    source_type,
                                    sha256,
                                    trust_status,
                                    created_at
                                )
                            VALUES
                                (
                                    :id,
                                    :workspace_id,
                                    :filename,
                                    'file',
                                    :sha256,
                                    'verified',
                                    CURRENT_TIMESTAMP
                                )
                        """),
                        {
                            "id": source_id,
                            "workspace_id": workspace_id,
                            "filename": f"{role}.txt",
                            "sha256": uuid4().hex + uuid4().hex,
                        },
                    )

                print("PASS: Two workspaces and test records created")

                # Test each restricted identity independently.
                for index, role in enumerate(roles):
                    conn.execute(text(f"SET LOCAL ROLE {role}"))

                    assert conn.scalar(text("SELECT current_user")) == role

                    visible_grants = (
                        conn.execute(
                            text("""
                            SELECT workspace_id
                            FROM public.memory_agent_workspace_grants
                        """)
                        )
                        .scalars()
                        .all()
                    )

                    visible_claims = (
                        conn.execute(
                            text("""
                            SELECT id
                            FROM public.claims
                            WHERE id IN (:claim_a, :claim_b)
                        """),
                            {
                                "claim_a": claims[0],
                                "claim_b": claims[1],
                            },
                        )
                        .scalars()
                        .all()
                    )

                    visible_sources = (
                        conn.execute(
                            text("""
                            SELECT id
                            FROM public.sources
                            WHERE id IN (:source_a, :source_b)
                        """),
                            {
                                "source_a": sources[0],
                                "source_b": sources[1],
                            },
                        )
                        .scalars()
                        .all()
                    )

                    assert visible_grants == [workspaces[index]]
                    assert visible_claims == [claims[index]]
                    assert visible_sources == [sources[index]]

                    print(
                        f"PASS: {role} sees only its own workspace, claim, and source"
                    )

                    # The test identity is read-only.
                    for table in ("claims", "sources"):
                        assert not conn.scalar(
                            text("""
                                SELECT has_table_privilege(
                                    current_user,
                                    :table_name,
                                    'INSERT'
                                )
                            """),
                            {"table_name": f"public.{table}"},
                        )

                    conn.execute(text("RESET ROLE"))

                print("PASS: Cross-workspace reads blocked")
                print("PASS: Restricted identities cannot insert")

            finally:
                # Never persist temporary roles or test data.
                transaction.rollback()

        print("PASS: All test changes rolled back")
        print("\nPASS: Claims and sources RLS isolation")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
