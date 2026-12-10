"""Adversarial RLS tests for core operational memory tables.

Verifies workspace isolation for:
- memory_workspaces
- memory_generations
- generation_claim_versions
- dependency_edges

Also rejects foreign-workspace and NULL-workspace provenance inserts.

All temporary PostgreSQL roles and records are rolled back.
"""

from __future__ import annotations

import os
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError

READ_TABLES = (
    "memory_agent_workspace_grants",
    "memory_workspaces",
    "memory_generations",
    "generation_claim_versions",
    "dependency_edges",
)

TARGETS = (
    ("memory_workspaces", "workspace"),
    ("memory_generations", "generation"),
    ("dependency_edges", "edge"),
)


def expect_denied(conn, statement, params, description):
    """Require permission denial and rollback the failed savepoint."""
    try:
        with conn.begin_nested():
            conn.execute(text(statement), params)
    except DBAPIError as exc:
        actual = getattr(exc.orig, "sqlstate", None)
        assert actual == "42501", f"{description}: expected 42501, got {actual}"
        print(f"PASS: {description} (42501)")
    else:
        raise AssertionError(f"SECURITY FAILURE: {description} was permitted")


def main() -> None:
    if os.environ.get("ENVIRONMENT") != "test":
        raise RuntimeError("TEST_ENVIRONMENT_REQUIRED")

    for variable in ("DATABASE_URL", "TEST_DATABASE_URL"):
        parsed = make_url(os.environ[variable])
        assert parsed.database == "memoryshield_test"
        assert parsed.port == 5434

    suffix = uuid4().hex[:12]
    roles = (
        f"ms_op_a_{suffix}",
        f"ms_op_b_{suffix}",
    )

    records = [
        {
            "workspace": str(uuid4()),
            "generation": str(uuid4()),
            "source": str(uuid4()),
            "claim": str(uuid4()),
            "version": str(uuid4()),
            "edge": str(uuid4()),
            "new_edge": str(uuid4()),
        }
        for _ in roles
    ]

    engine = create_engine(os.environ["TEST_DATABASE_URL"])

    edge_insert = """
        INSERT INTO public.dependency_edges
            (
                id, workspace_id, parent_type, parent_id,
                child_type, child_id, relationship_type,
                created_at
            )
        VALUES (
            :id, :workspace, 'claim_version', :version,
            'generation', :generation, 'included_in',
            CURRENT_TIMESTAMP
        )
    """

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

                    for table in READ_TABLES:
                        conn.execute(text(f"GRANT SELECT ON public.{table} TO {role}"))

                    conn.execute(
                        text(f"GRANT INSERT ON public.dependency_edges TO {role}")
                    )

                print("PASS: Two restricted roles provisioned")

                # Administrator prepares fixtures for both workspaces.
                for role, item in zip(roles, records, strict=True):
                    conn.execute(
                        text("""
                            INSERT INTO public.memory_workspaces
                                (id, workspace_key, revision, created_at)
                            VALUES (:id, :key, 0, CURRENT_TIMESTAMP)
                        """),
                        {
                            "id": item["workspace"],
                            "key": f"phase-f-{role}",
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.memory_agent_workspace_grants
                                (role_name, workspace_id)
                            VALUES (:role, :workspace)
                        """),
                        {
                            "role": role,
                            "workspace": item["workspace"],
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.memory_generations
                                (
                                    id, workspace_id, state,
                                    base_revision, created_at
                                )
                            VALUES (
                                :id, :workspace, 'candidate',
                                0, CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": item["generation"],
                            "workspace": item["workspace"],
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.sources
                                (
                                    id, workspace_id, filename,
                                    source_type, sha256, trust_status,
                                    created_at
                                )
                            VALUES (
                                :id, :workspace, :filename,
                                'file', :digest, 'verified',
                                CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": item["source"],
                            "workspace": item["workspace"],
                            "filename": f"{role}.txt",
                            "digest": uuid4().hex + uuid4().hex,
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.claims
                                (
                                    id, workspace_id, subject_key,
                                    field_key, created_at
                                )
                            VALUES (
                                :id, :workspace, :subject,
                                'rls_test', CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": item["claim"],
                            "workspace": item["workspace"],
                            "subject": f"phase_f_{role}",
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.claim_versions
                                (
                                    id, claim_id, version_number,
                                    value, source_id, trust_status,
                                    visibility_status, created_at
                                )
                            VALUES (
                                :id, :claim, 1, 'Test memory',
                                :source, 'verified', 'eligible',
                                CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": item["version"],
                            "claim": item["claim"],
                            "source": item["source"],
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.generation_claim_versions
                                (
                                    generation_id, claim_id,
                                    version_id, workspace_id
                                )
                            VALUES (
                                :generation, :claim,
                                :version, :workspace
                            )
                        """),
                        {
                            "generation": item["generation"],
                            "claim": item["claim"],
                            "version": item["version"],
                            "workspace": item["workspace"],
                        },
                    )

                    conn.execute(
                        text(edge_insert),
                        {
                            "id": item["edge"],
                            "workspace": item["workspace"],
                            "version": item["version"],
                            "generation": item["generation"],
                        },
                    )

                print("PASS: Two independent workspace fixtures created")

                for index, role in enumerate(roles):
                    own = records[index]
                    other = records[1 - index]

                    conn.execute(text(f"SET LOCAL ROLE {role}"))

                    assert conn.scalar(text("SELECT current_user")) == role

                    for table, key in TARGETS:
                        ids = (
                            conn.execute(
                                text(
                                    f"SELECT id FROM public.{table} "
                                    "WHERE id IN (:own, :other)"
                                ),
                                {
                                    "own": own[key],
                                    "other": other[key],
                                },
                            )
                            .scalars()
                            .all()
                        )

                        assert ids == [own[key]], (role, table, ids)

                        print(f"PASS: {role} isolated on {table}")

                    memberships = (
                        conn.execute(
                            text("""
                            SELECT workspace_id
                            FROM public.generation_claim_versions
                            WHERE generation_id IN (:own, :other)
                        """),
                            {
                                "own": own["generation"],
                                "other": other["generation"],
                            },
                        )
                        .scalars()
                        .all()
                    )

                    assert memberships == [own["workspace"]]

                    print(f"PASS: {role} isolated on generation_claim_versions")

                    # Valid provenance insertion.
                    conn.execute(
                        text(edge_insert.replace("'included_in'", "'verified_in'")),
                        {
                            "id": own["new_edge"],
                            "workspace": own["workspace"],
                            "version": own["version"],
                            "generation": own["generation"],
                        },
                    )

                    print(f"PASS: {role} inserted own provenance")

                    # Forbidden foreign-workspace insertion.
                    expect_denied(
                        conn,
                        edge_insert,
                        {
                            "id": str(uuid4()),
                            "workspace": other["workspace"],
                            "version": other["version"],
                            "generation": other["generation"],
                        },
                        f"{role} foreign provenance denied",
                    )

                    # NULL ownership must never bypass the policy.
                    expect_denied(
                        conn,
                        edge_insert,
                        {
                            "id": str(uuid4()),
                            "workspace": None,
                            "version": own["version"],
                            "generation": own["generation"],
                        },
                        f"{role} NULL workspace denied",
                    )

                    for table in (
                        "memory_workspaces",
                        "memory_generations",
                        "generation_claim_versions",
                        "dependency_edges",
                    ):
                        for privilege in (
                            "UPDATE",
                            "DELETE",
                            "TRUNCATE",
                        ):
                            allowed = conn.scalar(
                                text("""
                                    SELECT has_table_privilege(
                                        current_user,
                                        :table,
                                        :privilege
                                    )
                                """),
                                {
                                    "table": f"public.{table}",
                                    "privilege": privilege,
                                },
                            )
                            assert not allowed, (role, table, privilege)

                    print(f"PASS: {role} has no mutation privileges")

                    conn.execute(text("RESET ROLE"))

                print("PASS: Operational workspace RLS checks")

            finally:
                transaction.rollback()

        print("PASS: Temporary roles and fixtures rolled back")
        print("\nPASS: Phase F operational memory isolation")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
