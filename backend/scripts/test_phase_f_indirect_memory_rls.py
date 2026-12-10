"""Adversarial RLS test for indirectly owned memory records.

Tests:
- claim_versions through claims
- retrieval_events through workspace_id
- agent_decisions through retrieval_events

All roles, grants, and fixture data are rolled back.
Only run against the isolated MemoryShield test database.
"""

from __future__ import annotations

import json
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
        f"ms_ind_a_{suffix}",
        f"ms_ind_b_{suffix}",
    )

    records = [
        {
            "workspace": str(uuid4()),
            "source": str(uuid4()),
            "claim": str(uuid4()),
            "version": str(uuid4()),
            "generation": str(uuid4()),
            "retrieval": str(uuid4()),
            "decision": str(uuid4()),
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
                ), "Administrative test connection required"

                print("PASS: Isolated administrative connection")

                readable_tables = (
                    "memory_agent_workspace_grants",
                    "claims",
                    "claim_versions",
                    "retrieval_events",
                    "agent_decisions",
                )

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

                    for table in readable_tables:
                        conn.execute(text(f"GRANT SELECT ON public.{table} TO {role}"))

                print("PASS: Two restricted test identities created")

                for index, role in enumerate(roles):
                    data = records[index]

                    conn.execute(
                        text("""
                            INSERT INTO public.memory_workspaces
                                (id, workspace_key, revision, created_at)
                            VALUES
                                (:id, :key, 0, CURRENT_TIMESTAMP)
                        """),
                        {
                            "id": data["workspace"],
                            "key": f"phase-f-{role}",
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.memory_agent_workspace_grants
                                (role_name, workspace_id)
                            VALUES (:role, :workspace_id)
                        """),
                        {
                            "role": role,
                            "workspace_id": data["workspace"],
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
                                :id, :workspace_id, :filename,
                                'file', :digest, 'verified',
                                CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["source"],
                            "workspace_id": data["workspace"],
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
                                :id, :workspace_id, :subject_key,
                                'isolation_test', CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["claim"],
                            "workspace_id": data["workspace"],
                            "subject_key": f"phase_f_{role}",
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
                                :id, :claim_id, 1,
                                :value, :source_id, 'verified',
                                'eligible', CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["version"],
                            "claim_id": data["claim"],
                            "value": f"Test value for {role}",
                            "source_id": data["source"],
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
                                :id, :workspace_id, 'candidate',
                                0, CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["generation"],
                            "workspace_id": data["workspace"],
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.retrieval_events
                                (
                                    id, workspace_id, generation_id,
                                    run_id, query, retrieved_version_ids,
                                    created_at
                                )
                            VALUES (
                                :id, :workspace_id, :generation_id,
                                :run_id, 'RLS isolation test',
                                CAST(:versions AS json),
                                CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["retrieval"],
                            "workspace_id": data["workspace"],
                            "generation_id": data["generation"],
                            "run_id": f"test-{role}",
                            "versions": json.dumps([data["version"]]),
                        },
                    )

                    conn.execute(
                        text("""
                            INSERT INTO public.agent_decisions
                                (
                                    id, run_id, retrieval_event_id,
                                    output, created_at
                                )
                            VALUES (
                                :id, :run_id, :retrieval_id,
                                'Test decision', CURRENT_TIMESTAMP
                            )
                        """),
                        {
                            "id": data["decision"],
                            "run_id": f"test-{role}",
                            "retrieval_id": data["retrieval"],
                        },
                    )

                print("PASS: Two independent memory histories created")

                targets = (
                    ("claim_versions", "version"),
                    ("retrieval_events", "retrieval"),
                    ("agent_decisions", "decision"),
                )

                for index, role in enumerate(roles):
                    own = records[index]
                    other = records[1 - index]

                    conn.execute(text(f"SET LOCAL ROLE {role}"))

                    assert conn.scalar(text("SELECT current_user")) == role

                    for table, key in targets:
                        visible = (
                            conn.execute(
                                text(
                                    f"SELECT id FROM public.{table} "
                                    "WHERE id IN (:own_id, :other_id)"
                                ),
                                {
                                    "own_id": own[key],
                                    "other_id": other[key],
                                },
                            )
                            .scalars()
                            .all()
                        )

                        assert visible == [own[key]], (
                            f"{role} can see unexpected {table} records: {visible}"
                        )

                        print(f"PASS: {role} isolated on {table}")

                        for privilege in ("INSERT", "UPDATE", "DELETE"):
                            assert not conn.scalar(
                                text("""
                                    SELECT has_table_privilege(
                                        current_user,
                                        :table_name,
                                        :privilege
                                    )
                                """),
                                {
                                    "table_name": f"public.{table}",
                                    "privilege": privilege,
                                },
                            ), f"{role} has unexpected {privilege} on {table}"

                    conn.execute(text("RESET ROLE"))

                print("PASS: Cross-workspace indirect reads blocked")
                print("PASS: Test identities have no write privileges")

            finally:
                transaction.rollback()

        print("PASS: Temporary roles and fixtures rolled back")
        print("\nPASS: Indirect memory RLS isolation")

    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
