# SOC Lab · Phases 4–7

## Phase 7 · OpenAI analyst

1. Start the lab as described below. Visit [Sentinel](http://127.0.0.1:8000/dashboard/) and choose AI analyst. The default selection is a synthetic Windows Security 4625 event. [Key status](http://127.0.0.1:8000/api/ai/status) only checks local configuration.
2. To replace a key, open Connect OpenAI.cmd from the backend folder. Enter a project key in the masked dialog. Windows DPAPI encrypts it in %LOCALAPPDATA%\SocLabBackend\openai.dpapi. An OPENAI_API_KEY environment variable takes precedence. Keep both out of source control. Revoke unused keys in the OpenAI project.
3. For real evidence, open an alert or case and choose Review with AI analyst. Check the local preview. The backend reads a single record, strips identifying fields, and allows only numeric rule and event IDs, known rule labels, severity, level and validated ATT&CK IDs. A fingerprint binds the confirmation to that selection and model.
4. Send to OpenAI makes one potentially billable Responses API request with fixed instructions and the preview. No tools are enabled. The request sets store to false. Review the OpenAI data controls and your organization's sharing rules before using sensitive data. The dashboard never sends alerts automatically.
5. Verify the assessment against original evidence. Reports clear when leaving the view. Record verified findings manually in case notes. The advisory result cannot close cases or change endpoints.
6. HTTP 429 can indicate a rate, credit or spend limit. Check [billing](https://platform.openai.com/settings/organization/billing/overview) and [limits](https://platform.openai.com/settings/organization/limits) for the correct API organization and project. A timeout may still be billable. Do not loop retries. The app allows one in-flight generation and a ten-second cooldown per process.

Keep this unauthenticated API on loopback. Other programs running as your Windows user may use your credentials. Credential encryption does not isolate them from those programs.

## Phase 6 · React dashboard

Open [Sentinel](http://127.0.0.1:8000/dashboard/). After a reboot, follow the startup commands below. FastAPI serves the compiled React app. No separate Node process is needed to view it. Use the menu at top left on smaller screens.

1. Select **Total alerts** to open Security alerts. Search for `4616`, then select a row. Compare the record ID and UTC timestamp with Windows Event Viewer. Dates filter within the rolling 24-hour window. Clear filters to start over.
2. Select **Failed logins** on Overview for Windows event 4625. Zero means no matching indexed alerts in this window. A high Wazuh level alone does not establish a compromise.
3. In Threat intelligence select a technique or group. Mappings overlap. In Endpoints, check the last reported status and time. The Wazuh manager may appear in alert rankings separately from enrolled agents.
4. To save a case, open an alert, choose a status, enter notes and select **Create incident**. Use Incidents to append findings or close it. The list shows the latest 100 updated cases. The casebook handles bulk imports.
5. Auto refresh runs every minute on visible pages and pauses while inspecting a record. Live polling does not archive each event. The timeline uses UTC 15-minute buckets including partial boundary buckets. Rapidly arriving events can shift pages between requests. Narrow the search to page beyond the first 9,820 matches.
6. AI analyst provides local previews and an optional OpenAI review as described above.

From the frontend folder, run `npm.cmd ci --ignore-scripts` if packages are missing. Edit src.jsx or style.css and run `npm.cmd run build`, then refresh the browser. For repeated edits use `npm.cmd run watch`. Build before starting FastAPI on a fresh checkout. The API reads the compiled files from frontend/dist and serves them under /dashboard/. Relative requests use the same local origin as the API. Keep this unauthenticated lab on localhost.

## Phase 5 · PostgreSQL casebook

After a Windows restart, open PowerShell in this backend folder using the original Windows account. Start Soc-Server in VirtualBox for live imports. Saved history works even when Ubuntu is offline.

```powershell
$py = (Resolve-Path '..\..\..\work\soc-venv\Scripts\python.exe').Path
& $py manage_db.py start
& $py run.py
```

1. Open [Connection](http://127.0.0.1:8000/database) and check for PostgreSQL connected. [Database status](http://127.0.0.1:8000/api/database) shows the database, role and counts.
2. Check [live health](http://127.0.0.1:8000/health) for the indexer. Choose Import to fetch a batch of recent Wazuh alerts. Repeated IDs are skipped. Imports run on demand and can miss alerts between batches.
3. Choose Save case, select an alert, enter your findings and save. Each alert can have one case. Use Case history to add a note or change its status. Reload to verify the saved timeline.
4. If live health returns 503, open [Case history](http://127.0.0.1:8000/database#history) to review saved cases while you check Ubuntu. If database status fails, check `& $py manage_db.py status` and start PostgreSQL if stopped.
5. Stop the foreground API with Ctrl+C. Use `& $py manage_db.py stop` for a clean database shutdown. Neither process starts automatically at sign-in.

PostgreSQL 18 runs at 127.0.0.1 on port 5432. Data lives under `%LOCALAPPDATA%\SocLabBackend\pg18\data`. Windows DPAPI protects the login secrets. Keep this folder private. The local API has no login and can write cases, so keep it on loopback.

FastAPI uses the restricted soc_api role in soc_dashboard. Follow [schema.sql](schema.sql) from agents to alerts to incidents to investigations. GET /api/incidents computes live detections. GET /api/cases returns saved incidents. GET /api/cases/1 shows the first investigation with its notes.

## Phase 4 · Live Wazuh searches

The Windows FastAPI process reads the Ubuntu Wazuh indexer over TLS on demand. The [walkthrough](http://127.0.0.1:8000/) and [Swagger](http://127.0.0.1:8000/docs) are local to this computer. A Wazuh dashboard login is independent of these requests.

## Run the live lesson

1. Start Soc-Server in VirtualBox. Wait for the Wazuh indexer and the soc-index.socket relay to become ready.
2. Open this backend folder in VS Code. From PowerShell here, use the existing virtual environment after a restart.

   ```powershell
   ..\..\..\work\soc-venv\Scripts\python.exe run.py
   ```

3. Visit [health](http://127.0.0.1:8000/health). Expect source **indexer**, a 24h window, and a recent newest timestamp when alerts are flowing. Live mode returns 503 if it cannot read the source. It never silently loads the snapshot.
4. In Swagger, expand GET /api/alerts, choose Try it out, enter agent_id 001 and event_id 4616, and Execute. The source and total match count are in the response headers. Compare the record_id with Windows Security → Details → EventRecordID. The returned id is the OpenSearch document ID for the detail route.
5. For a Wazuh comparison, sign into [Threat Hunting](https://127.0.0.1:8443/app/threat-hunting), select Events and Last 24 hours, then search `agent.id: "001" AND data.win.system.eventID: "4616"`. Historical records age out of this rolling window.
6. Refresh the walkthrough or press Run again to request new results. Stop a foreground server with Ctrl+C. The initial background server ends on shutdown. No startup task is installed.

## Recreate the Python environment

Tested with Python 3.15 on Windows. From this folder, use a fresh local environment if the original environment is missing.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Use `run.py --snapshot` for four reconstructed reference alerts or `run.py --export PATH` for a local JSON array, OpenSearch hits response or JSONL file. These modes work without the live credentials. The startup script defaults to live. Launching uvicorn directly without SOC_LIVE=1 uses offline mode.

## Routes and limits

- GET /api/alerts filters in the indexer by agent_id, rule_id, event_id and severity. Maximum 200 per page and offset 9800. The response headers X-Total-Count and X-SOC-Truncated describe pagination. The set can shift between requests.
- GET /api/alerts/{id} returns one normalized alert in the same window. A missing ID returns 404. Invalid filters return 422.
- GET /api/agents shows latest monitoring samples for up to 500 agents. Check observed_at and last_seen. Status can lag the actual connection.
- GET /api/incidents groups five or more 4625 events in five minutes by agent and known IP. Reviews the newest 5,000 failed logons and skips missing IP addresses. A match needs investigation. Incident state is calculated on request and is not persisted.
- GET /api/statistics counts the rolling window across agents, including up to 500 rule buckets. The local severity bands are 0–3 low, 4–7 medium, 8–11 high and 12–16 critical. Application errors can dominate high counts. A level does not prove an attack.

## Local configuration and safety

The Windows host forwards 127.0.0.1:19200 to the guest NAT address 10.0.2.15:19200. Ubuntu's soc-index.socket and soc-index.service relay to 127.0.0.1:9200. The indexer's original listener stays local. Keep the default NAT layout. The guest filters incoming relay connections to the NAT gateway. Do not bridge or expose this service.

The soc_lab_view_04 role grants read access to wazuh-alerts-* and wazuh-monitoring-*. The cluster also automatically assigned own_index, a separate personal-index role. The backend issues only read searches on the two lab patterns. The local API has no login, so other local programs can query it. Keep it on loopback.

The encrypted reader.dpapi and pinned public indexer.pem are under %LOCALAPPDATA%\SocLabBackend outside the project. Only use these with the original Windows profile. Never commit them. On certificate rotation, verify the new fingerprint through the VM before replacing the pinned certificate. Never disable TLS checks. If the VM is down, start it before diagnosing credentials.

## Verification

From this folder with the live server running, use a second PowerShell session.

```powershell
$env:SOC_TEST_LIVE = "1"
..\..\..\work\soc-venv\Scripts\python.exe -m pytest -q
```

All 14 tests passed during commissioning. Live Swagger returned four 4616 alerts for agent 001 including record 92563. The five earlier Windows failures were outside Wazuh's collection period. A zero-result query means no matching indexed alerts in the window. The latest 100 rule 60602 records sampled during validation had provider IPF and Windows event ID 17. Investigate the application errors separately before changing rules or suppressing alerts.
