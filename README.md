# MemoryShield AI

**Trace it. Prove it. Reverse it.**
Forensics and safe recovery for poisoned AI agent memory.

Built by **Naina Khankar** and **Atharva Karle** for the IBM Bob hackathon. Research prototype, synthetic data only.

![Contamination trace in the MemoryShield console](submission/screenshots/scene-03-exposure-trace.png)

---

## The problem

AI agents keep facts outside the language model: supplier records, documents, notes and past decisions. If someone tampers with one stored fact, the agent repeats it with full confidence.

**Example (synthetic):** a procurement assistant has a supplier's bank account on file. A poisoned record changes it to `999999`, and the agent recommends paying the wrong account.

This is a recognised risk. OWASP lists *Memory and Context Poisoning* as **ASI06** in its [Top 10 for Agentic Applications 2026](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/). Payment redirection fraud of this kind (business email compromise) cost businesses **$2.77 billion in 2024**, according to the FBI's IC3 report.

Detection tools can flag suspicious text. They can't answer the questions a team needs answered:

1. Where did the bad fact come from?
2. Which decisions already used it?
3. How do we restore the correct memory safely?

## Our solution

MemoryShield is a memory forensics and recovery layer for AI agents. Every fact keeps a record of its source, and every agent decision records exactly which fact versions it read. That makes four things possible:

| Step | What happens |
|---|---|
| **1. Trace** | Follow the bad fact back to its source and forward to every retrieval and decision that used it |
| **2. Rebuild** | Build a clean candidate memory from verified evidence only. Facts the poisoning didn't touch stay as they are |
| **3. Replay** | Ask the agent the same questions on the candidate memory, to prove the wrong answer is fixed and correct answers are unchanged |
| **4. Sign and switch** | A reviewer approves with an Ed25519 signature. Only then is the old memory retired and the clean one activated, in a single transaction |

## AI approach and architecture

```
React + Vite console  ->  FastAPI (Python)  ->  Memory gateway  ->  PostgreSQL 16
                                                (workspace and       (row-level security,
                                                 provenance checks)   append-only evidence)
```

- **Provenance data model:** source -> claim -> version -> generation -> retrieval -> decision. Each retrieval records the exact version IDs it returned, and each decision links to that retrieval.
- **Append-only evidence:** database triggers block edits and deletes on sources, versions, retrievals and decisions.
- **Workspace isolation:** PostgreSQL row-level security, with a restricted database login for each agent.
- **Signed approvals:** Ed25519 signatures bound to the exact candidate and replay results, with an allow-list of reviewers and no self-approval.
- **Atomic activation:** the candidate's SHA-256 fingerprint is re-checked, then the old generation is retired and the new one activated in one transaction.
- **AI model:** the ProcurePilot demo agent is built to run on **IBM Granite** through Ollama. Recovery decisions never depend on model output. The checks are deterministic, and the recorded demo uses a deterministic test model.

More detail: [threat model](docs/threat-model.md), [architecture decision](docs/adr/0001-core-architecture.md), [implementation contract](docs/implementation-contract.md), [Phase F security notes](PHASE_F.md).

## How IBM Bob was used

IBM Bob was our primary development tool (see the [implementation contract](docs/implementation-contract.md)). We wrote a detailed implementation contract first, then built it with Bob one phase at a time, adding tests at every step:

| Date | Phase | What was built |
|---|---|---|
| 28 Nov | Foundations | Data model, synthetic document parser, ProcurePilot agent, Granite integration |
| 29 Nov | Provenance | Source tracking and a contamination sandbox |
| 30 Nov | Investigation | Trace engine: backwards to source, forwards to decisions |
| 1 Dec | Rebuild | Selective recovery candidates from verified evidence |
| 7 Dec | Approvals | Replay checks and signed reviewer approvals |
| 10 Dec | Security | Row-level security, restricted agent logins, atomic activation |

## Selected challenge theme

**Wildcard Challenge.** As AI agents take on real work, such as approving supplier payments, the memory they rely on has to be traceable, verifiable and recoverable. MemoryShield makes that possible.

## Status

| Works today | Next milestones |
|---|---|
| Provenance gateway and append-only evidence | Production-grade database logins for approval and activation |
| Workspace isolation with row-level security | A live end-to-end API acceptance test |
| Investigation, candidate rebuild and replay | A fresh full run of the backend test suite |
| Ed25519 approvals and atomic activation (worked in a recorded test run) | |

**Tests:** the last full backend run passed 308 tests. The frontend passes 10/10 tests (rerun on 10 Dec 2026, output in [`submission/test-results`](submission/test-results)).

## Try the demo

The guided demo plays back a recorded synthetic case, so it needs no database.

```bash
cd frontend
npm ci
npm run dev
```

Open http://127.0.0.1:5173 and choose **Guided demo**.

### Run the backend (optional)

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose up -d            # PostgreSQL 16 on localhost:5434
cd backend
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

Run the tests against a separate test database. See [PHASE_F.md](PHASE_F.md) for the exact commands.

## Submission materials

| Folder | Contents |
|---|---|
| [`submission/presentation`](submission/presentation) | Pitch deck with narration in the speaker notes |
| [`submission/screenshots`](submission/screenshots) | Screenshots of the demo console |
| [`submission/test-results`](submission/test-results) | Frontend test output |

## Certificates

Both team members completed IBM SkillsBuild's *How IBM Bob and AI Tools Are Changing the Way Solutions Are Built*. See [certificates/](certificates/).

## Team

| Name | Role |
|---|---|
| **Atharva Karle** | Backend, security and recovery engine |
| **Naina Khankar** | Testing and verification, documentation, demo and presentation |

---

*All data in this project is synthetic. MemoryShield is a research prototype, not a production system.*
