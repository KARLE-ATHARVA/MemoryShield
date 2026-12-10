# MemoryShield recovery console

Open **Overview → Launch guided demo** to follow the Acme payment-account investigation. Each of the nine scenes has a shareable hash URL. Reloading a scene restores its position. In the trace, select a node to inspect its source record, or zoom and scroll to follow the recorded edges. In ProcurePilot, switch between the original decision and the candidate replay to compare the answer and its citations.

## Local setup

Use Node 24 or newer, npm, and the project's Python 3.12 backend environment. From the repository root:

```sh
cd frontend
npm ci
npm run dev -- --host 127.0.0.1
```

Open **http://127.0.0.1:5173**. The recorded demo works offline after installation. To enable live workspace reads, launch the configured backend in a second terminal. The following uses the existing local project configuration and selects its isolated test database:

```sh
cd backend
set -a
source ../.env
set +a
export ENVIRONMENT=test
export DATABASE_URL="${DATABASE_URL%/*}/memoryshield_test"
export TEST_DATABASE_URL="$DATABASE_URL"
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log
```

For this local test environment, the approved configuration uses the existing restricted `memoryshield_agent_agent_a` login and a workspace grant for the recorded recovery case. Start the backend with the protected registry:

```sh
cd backend
set -a
source ../.env
set +a
export ENVIRONMENT=test
export DATABASE_URL="${DATABASE_URL%/*}/memoryshield_test"
export TEST_DATABASE_URL="$DATABASE_URL"
.venv/bin/python -m scripts.step4_demo_access serve
```

In Live workspace, enter `sandbox-phase-f-replay-31648042-0bbd-4e3d-b375-49362daf4726` as the workspace key. On macOS copy the token directly to the clipboard with `pbcopy < backend/.step4_demo_token` from the repository root, then paste it into the password field. The retrieval ID is optional. Clear the clipboard after use. The token and registry are local ignored files with mode 600. The registry contains the restricted database connection, so keep both files private.

The one-time `prepare` command in `scripts.step4_demo_access` adds this grant and creates those files. Run it only after explicit authorization for the security change. It checks the isolated database and restricted role before writing, and refuses to overwrite existing credentials.

## Data and authority

| View | Evidence |
| --- | --- |
| Overview, explorer, investigation | Six persisted claim versions, their sources, generation membership and dependency edges in the synthetic case export |
| ProcurePilot, replay | Original retrieval/decision and recorded Granite test-double output, including the impacted account and benign address fixtures, expected answers and provenance checks |
| Approval and recovery | Ed25519 V2 reviewer record, independent verifier decisions and failure codes, retired baseline, active candidate and committed activation audit |
| Live workspace | Same-origin FastAPI readiness, active generation and retrieval metadata endpoints using the agent's existing authorization |

The recorded views use `src/case.json`. The scoped SELECT in `demo-case.sql` documents how to reproduce it from local `memoryshield_test`. It selects one synthetic job and its active candidate. The browser displays the recorded verifier verdict. Signature validation and activation belong to the trusted backend. Historical approval expiry and revocation are distinct from a committed activation. The case contains no quarantine event or audit row for a rejected activation retry. The console does not infer either event.

The Vite dev server proxies `/api` to loopback port 8000. For a static deployment, serve `dist/` and route the live read endpoints under the same HTTPS origin to FastAPI. Keep credentials out of Vite variables, the bundle and query strings.

## Verification

From `frontend/`:

```sh
npm test
npm run lint
npm run build
```

For authenticated end-to-end verification, use the same isolated test environment as above. From the repository root, run:

```sh
backend/.venv/bin/python frontend/tests/live_browser.py
```

This test needs the existing Agent A login file and an existing readable workspace on localhost port 5434. It confirms the restricted connection identity, reads existing grants through RLS, uses the approved local bearer token and starts FastAPI and Vite on loopback ports 8014 and 5174. Headless Chrome exercises the routes, all demo scenes, reload, mobile graph, authentication denial, cross-workspace denial and an authorized generation read. When existing retrieval history is present it also reads and checks that metadata. The harness closes both test servers and removes its Chrome profile. Set `CHROME_PATH` for a custom Chrome installation, and `SCREENSHOT_DIR` to capture PNGs.

The backend regression suite runs from `backend/` with the isolated test environment above:

```sh
.venv/bin/python -m pytest tests/ -q
```

Screenshots from the browser run are in `screenshots/`.
