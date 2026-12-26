
# Federated Web App Fuzzer — research prototype integration

This keeps the existing React/Vite UI and Python/aiohttp fuzzer engine. Flutter is not used.

## Run locally
1. Install Python requirements: `pip install -r requirements.txt`
2. Install frontend dependencies: `cd frontend && npm install`
3. From the repository root run: `python desktop/run.py`
4. In Chrome open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select `browser-extension/`.
5. Open `http://127.0.0.1:8765/status`, then register a display name by POSTing JSON `{"name":"Participant 1"}` to `http://127.0.0.1:8765/enroll` (a registration UI is the next small integration step).
6. Set `FUZZER_FL_SERVER` to the cloud coordinator URL before launching the agent.

## Cloud coordinator
Run `python cloud/coordinator.py` on the VPS. It exposes `/api/health`, `/api/update`, `/api/model`, and `/api/dashboard`. Put it behind HTTPS before remote participants connect.

## Data boundary
The extension is passive-only. It sends hostname, normalized URL path and HTTP status to localhost. It does not collect response bodies, form values, cookies, credentials, or query strings. Observations stay in local SQLite; only small aggregate frequency summaries are sent to the coordinator.

## Prototype limitations
This is an initial research scaffold, not production security. The first aggregation is weighted averaging of normalized observation summaries (a baseline-statistics FL experiment), not a trained vulnerability classifier. Open enrollment has no participant authentication; expose only behind HTTPS and add enrollment controls before inviting untrusted participants. Active fuzzing remains separate and must only target systems with explicit testing authorization.
