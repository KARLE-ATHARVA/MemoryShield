"""Adversarial INSERT tests for Phase F agent history RLS.

Tests authorized and unauthorized retrieval/decision writes.
All fixtures, roles and grants are transactionally rolled back.
"""

from __future__ import annotations

import os
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError


def expect_denied(conn, sql, params, label):
    """Require an access-denied error and roll back its savepoint."""
    try:
        with conn.begin_nested():
            conn.execute(text(sql), params)
    except DBAPIError as exc:
        code = getattr(exc.orig, "sqlstate", None)
        assert code == "42501", f"{label}: SQLSTATE {code}"
        print(f"PASS: {label} (42501)")
    else:
        raise AssertionError(f"{label}: forbidden operation succeeded")


def main():
    assert os.environ.get("ENVIRONMENT") == "test"

    url = make_url(os.environ["TEST_DATABASE_URL"])
    assert url.database == "memoryshield_test"
    assert url.port == 5434

    suffix = uuid4().hex[:12]
    roles = [f"ms_insert_a_{suffix}", f"ms_insert_b_{suffix}"]

    data = [
        {
            "workspace": str(uuid4()),
            "generation": str(uuid4()),
            "retrieval": str(uuid4()),
            "decision": str(uuid4()),
            "run": f"phase-f-{suffix}",
        }
        for _ in range(2)
    ]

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
                )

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

                    for table in (
                        "memory_agent_workspace_grants",
                        "retrieval_events",
                    ):
                        conn.execute(text(f"GRANT SELECT ON public.{table} TO {role}"))

                    conn.execute(
                        text(
                            "GRANT INSERT ON public.retrieval_events, "
                            f"public.agent_decisions TO {role}"
                        )
                    )

                print("PASS: Temporary restricted roles provisioned")

                for role, item in zip(roles, data, strict=True):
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

                print("PASS: Two independent workspaces prepared")

                for index, role in enumerate(roles):
                    own = data[index]
                    other = data[1 - index]

                    conn.execute(text(f"SET LOCAL ROLE {role}"))
                    assert conn.scalar(text("SELECT current_user")) == role

                    retrieval_sql = """
                        INSERT INTO public.retrieval_events
                            (
                                id, workspace_id, generation_id,
                                run_id, query, retrieved_version_ids,
                                created_at
                            )
                        VALUES (
                            :id, :workspace, :generation,
                            :run, 'INSERT isolation test',
                            CAST('[]' AS json), CURRENT_TIMESTAMP
                        )
                    """

                    own_retrieval_exists = conn.scalar(
                        text("""
                            SELECT EXISTS (
                                SELECT 1
                                FROM public.retrieval_events
                                WHERE id = :retrieval_id
                            )
                        """),
                        {"retrieval_id": own["retrieval"]},
                    )

                    if own_retrieval_exists:
                        # Agent A's test may have created this retrieval
                        # under the administrative identity.
                        # Do not attempt a duplicate INSERT.
                        print(f"PASS: {role} retrieval fixture already exists")
                    else:
                        conn.execute(
                            text(retrieval_sql),
                            {
                                "id": own["retrieval"],
                                "workspace": own["workspace"],
                                "generation": own["generation"],
                                "run": own["run"],
                            },
                        )

                        print(f"PASS: {role} inserted own retrieval")

                    expect_denied(
                        conn,
                        retrieval_sql,
                        {
                            "id": str(uuid4()),
                            "workspace": other["workspace"],
                            "generation": other["generation"],
                            "run": own["run"],
                        },
                        f"{role} cannot insert foreign retrieval",
                    )

                    decision_sql = """
                        INSERT INTO public.agent_decisions
                            (
                                id, retrieval_event_id,
                                run_id, output, created_at
                            )
                        VALUES (
                            :id, :retrieval,
                            :run, 'Test decision',
                            CURRENT_TIMESTAMP
                        )
                    """

                    conn.execute(
                        text(decision_sql),
                        {
                            "id": own["decision"],
                            "retrieval": own["retrieval"],
                            "run": own["run"],
                        },
                    )

                    print(f"PASS: {role} inserted own decision")

                    expect_denied(
                        conn,
                        decision_sql,
                        {
                            "id": str(uuid4()),
                            "retrieval": own["retrieval"],
                            "run": "incorrect-run-id",
                        },
                        f"{role} cannot forge decision run ID",
                    )

                    # Create the other workspace's historical
                    # retrieval under the administrative identity
                    # before attempting cross-workspace linkage.
                    conn.execute(text("RESET ROLE"))

                    foreign_retrieval_id = str(uuid4())

                    conn.execute(
                        text(retrieval_sql),
                        {
                            "id": foreign_retrieval_id,
                            "workspace": other["workspace"],
                            "generation": other["generation"],
                            "run": other["run"],
                        },
                    )

                    conn.execute(text(f"SET LOCAL ROLE {role}"))

                    expect_denied(
                        conn,
                        decision_sql,
                        {
                            "id": str(uuid4()),
                            "retrieval": foreign_retrieval_id,
                            "run": other["run"],
                        },
                        f"{role} cannot link foreign retrieval",
                    )

                    for table in ("retrieval_events", "agent_decisions"):
                        for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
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
                            assert not allowed, (
                                f"{role} unexpectedly has {privilege} on {table}"
                            )

                    print(f"PASS: {role} has no history mutation rights")

                    conn.execute(text("RESET ROLE"))

                print("PASS: Authorized and forbidden INSERT cases")

            finally:
                transaction.rollback()

        print("PASS: Temporary test changes rolled back")
        print("\nPASS: Phase F agent INSERT isolation")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
