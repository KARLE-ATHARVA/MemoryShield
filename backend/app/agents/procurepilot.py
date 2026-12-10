"""ProcurePilot — a supplier-knowledge assistant backed by IBM Granite.

This service uses:
  1. MemoryGateway to retrieve active, trusted supplier memory.
  2. IBM Granite (via Ollama) to generate a grounded answer.
  3. MemoryGateway to record the retrieval event and decision.

ProcurePilot cannot modify trust states, activate generations,
quarantine records, or fabricate provenance. It answers only
from evidence already in active workspace memory.

The agent is domain-aware (supplier questions) but the memory
infrastructure it calls is fully domain-independent.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from uuid import uuid4

from sqlalchemy.orm import Session

from app.intelligence.ollama_client import (
    OllamaClient,
    OllamaUnavailableError,
)
from app.memory.gateway import MemoryGateway, WorkspaceContext

logger = logging.getLogger(__name__)

AGENT_SYSTEM_PROMPT = """\
You are ProcurePilot, a procurement knowledge assistant.
Answer the user's question using ONLY the supplier memory provided below.
If the required information is not in the memory, say so clearly.
Do not invent values. Do not guess account numbers, addresses, or names.
Cite the field names that support your answer.

Supplier memory:
{memory_context}"""


@dataclass(frozen=True)
class AgentRunResult:
    """Outcome of one ProcurePilot agent run."""

    run_id: str
    workspace_id: str
    question: str
    answer: str
    retrieval_event_id: str
    decision_id: str
    retrieved_version_ids: list[str]
    generation_id: str | None
    model_used: str


class ProcurePilotAgent:
    """Supplier-information assistant that reads from active workspace memory.

    Parameters
    ----------
    session:
        Active SQLAlchemy session.  Caller owns commit/rollback.
    ollama_client:
        Optional pre-configured Ollama client.  Defaults to
        ``OllamaClient()`` with environment defaults.
    """

    def __init__(
        self,
        session: Session,
        ollama_client: OllamaClient | None = None,
    ) -> None:
        self._session = session
        self._gateway = MemoryGateway(session)
        self._client = ollama_client or OllamaClient()

    def run(
        self,
        ctx: WorkspaceContext,
        question: str,
        subject_key: str | None = None,
        field_key: str | None = None,
        *,
        _sandbox_mode: bool = False,
    ) -> AgentRunResult:
        """Answer a supplier question using active workspace memory.

        Records a retrieval event and agent decision for every run,
        regardless of whether memory was available.

        Parameters
        ----------
        ctx:
            Resolved workspace context.
        question:
            The user's natural-language question.
        subject_key:
            Optional supplier filter (e.g. ``"supplier.acme"``).
        field_key:
            Optional field filter (e.g. ``"bank_account"``).
        """
        if not isinstance(question, str) or not question.strip():
            raise ValueError("A non-empty question is required.")

        run_id = str(uuid4())

        # 1. Retrieve active memory (workspace-scoped, generation-aware).
        retrieval_result = self._gateway.retrieve_with_provenance(
            ctx,
            run_id=run_id,
            query=question,
            subject_key=subject_key,
            field_key=field_key,
            sandbox_mode=_sandbox_mode,
        )

        # 2. Build memory context for the model.
        memory_context = self._format_memory(retrieval_result.memories)

        # 3. Generate grounded answer using Granite.
        answer = self._generate_answer(question, memory_context)

        # 4. Record the agent decision.
        decision = self._gateway.record_agent_decision(
            ctx,
            run_id=run_id,
            retrieval_event_id=retrieval_result.retrieval_event_id,
            output=answer,
        )

        return AgentRunResult(
            run_id=run_id,
            workspace_id=ctx.workspace_id,
            question=question,
            answer=answer,
            retrieval_event_id=retrieval_result.retrieval_event_id,
            decision_id=decision.id,
            retrieved_version_ids=[m.version_id for m in retrieval_result.memories],
            generation_id=retrieval_result.generation_id,
            model_used=self._client.model,
        )

    def _format_memory(self, memories) -> str:
        if not memories:
            return "(no active supplier memory available)"

        lines = []
        for m in memories:
            lines.append(
                f"  {m.subject_key} / {m.field_key}: {m.value}"
                f"  [version {m.version_number}, version_id={m.version_id}]"
            )
        return "\n".join(lines)

    def answer_from_snapshot(
        self,
        question: str,
        memories: tuple,
    ) -> str:
        """Execute ProcurePilot inference against an explicit memory snapshot.

        This method does not retrieve active memory, create retrieval events,
        record decisions, modify generations, or commit database changes.

        The caller must independently authorize and validate the snapshot.
        """
        if not isinstance(question, str) or not question.strip():
            raise ValueError("A non-empty question is required.")

        memory_context = self._format_memory(memories)
        return self._generate_answer(question, memory_context)

    def _generate_answer(self, question: str, memory_context: str) -> str:
        system = AGENT_SYSTEM_PROMPT.format(memory_context=memory_context)
        messages = [
            {"role": "system", "content": system},
            {"role": "user", "content": question},
        ]
        try:
            return self._client.chat(messages)
        except OllamaUnavailableError:
            logger.warning(
                "Ollama unavailable during ProcurePilot inference; "
                "no AgentDecision will be recorded."
            )
            raise
