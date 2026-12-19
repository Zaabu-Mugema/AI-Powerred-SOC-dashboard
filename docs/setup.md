# Run Sentinel on Windows

## Choose a mode

- For a presentation, open [the standalone viewer](Sentinel.html). Everything it displays comes from sanitized training data.
- For the existing lab, start Soc-Server in VirtualBox. From the original backend folder, use the commands below under the same Windows account. Skip the startup commands for services already running.

```powershell
$py = (Resolve-Path '..\..\..\work\soc-venv\Scripts\python.exe').Path
& $py manage_db.py status
& $py manage_db.py start
& $py check_time.py
& $py run.py
```

Open [Sentinel](http://127.0.0.1:8000/dashboard/) or [local API documentation](http://127.0.0.1:8000/docs). Keep the terminal running. Stop FastAPI with Ctrl+C.

## Fresh checkout

The lab used Windows, Python 3.15, Node 26 and npm. From the repository root in PowerShell, build the UI and create a virtual environment.

```powershell
cd frontend
npm.cmd ci --ignore-scripts
npm.cmd run build
cd ..\backend
python -m venv .venv
$py = (Resolve-Path '.venv\Scripts\python.exe').Path
& $py -m pip install -r requirements.txt
& $py -m pytest -q
& $py run.py --export app/windows-replay.json
```

Use a free port 8000. The export serves alerts and clusters locally. Live analytics and writes are unavailable in this mode. For an entirely disconnected presentation with no database lookups, use the HTML viewer.

To rebuild that viewer after stopping the service, run `& $py demo.py` from backend, then `cd ..\frontend` and `node portfolio.mjs`. The generated demo.json is excluded from Git.

## Live prerequisites

1. Enroll a Windows agent with your Ubuntu Wazuh installation and confirm Security log collection. Verify the indexer certificate from Ubuntu. The specific loopback forwarding layout is described in [backend notes](../backend/README.md).
2. The backend expects a read-only role for wazuh-alerts-* and wazuh-monitoring-* and the login configured in app/indexer.py. Supply a verified indexer.pem and a Windows DPAPI-encrypted UTF-8 password in reader.dpapi under %LOCALAPPDATA%\SocLabBackend. These must be provisioned locally. Never copy another profile’s secrets.
3. For a new dedicated database, place PostgreSQL 18 binaries in %LOCALAPPDATA%\SocLabBackend\pg18\pgsql\bin. Confirm port 5432 is free. Run `& $py manage_db.py init` once for a fresh lab. Use start for an existing cluster.
4. Optionally run `& $py setup_openai.py` for masked key entry. Inspect the preview before sending. Each new request may cost money. No key is needed for the packaged assessment.
5. Run `& $py check_time.py` and then `& $py run.py`. In another configured backend shell, set `$env:SOC_TEST_DB='1'` and `$env:SOC_TEST_LIVE='1'` before running pytest to include lab integration tests. Use a dedicated lab database.

## Clock check after sleep

On this VM, `chronyc tracking` showed a trusted time source with a large outstanding correction. After checking the source and offset against Windows UTC, `sudo chronyc makestep` applied that correction immediately. Verify with `timedatectl`. A large jump can affect running applications. The virtual hardware clock was also stale, so copying it into the system clock would have made the discrepancy worse.

The clock utility compares the indexer's own date math with the Windows UTC request midpoint. An offset over five seconds or a slow query returns a nonzero exit code. Inspect Ubuntu with `date -u` and `timedatectl`. Check the time service and VM responsiveness before trusting relative searches. After synchronization, rerun the check and compare a fresh event's original Windows time with receipt time. Old index timestamps do not change automatically.
