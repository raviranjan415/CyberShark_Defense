# CyberShark Defense | AI SOC

**Pilot V3 · Forwarder 2.2.0** — Start with the [V3 deployment and verification guide](docs/RELEASE_CANDIDATE_V3.md). This build includes per-source monitoring, detection retries, reversible device suspension and single-use enrollment. It targets a private single-receiver pilot. The [V2 guide](docs/AI_SOC_RELIABILITY_V2.md) covers source configuration, two-machine setup, queue routing and optional model review.

This package includes the React console, a compiled frontend, FastAPI service, detection and review code, forwarder sources, a read-only MCP bridge and tests. Start with a private lab. The console starts empty until you connect an event source or send a test event.

## Start on Windows

1. Extract the whole ZIP to a writable private folder such as `%USERPROFILE%\CyberShark`. Install Python 3.12 with the Windows Python launcher.
2. Double-click **Start-Local.bat**. First launch creates a virtual environment and downloads Python packages, which requires internet access. Leave that window open. Node.js is unnecessary for this path.
3. When startup finishes, open [CyberShark login](http://127.0.0.1:8080/login). On a fresh default installation, the user ID is **CSDSADMIN_1011**. Read the generated password after `password=` in `data\initial_credentials.txt`.
4. Change the password under **Account security**. Sign back in and remove the initial password file. Restrict the installation folder to your Windows account. Set up a second authorized recovery administrator before enrolling in two-factor login.
5. Stop the local service with Ctrl+C. Run the same batch file to restart.

The Windows batch launcher serves the API and console on loopback by default. The new Python runner supports explicit LAN/TLS configuration (see the guide). It does not start or enroll an endpoint collector. An installation with an existing database keeps its users. A custom `CYBERSHARK_SEED_PASSWORD` or `CYBERSHARK_SECRETS_DIR` changes the first-login instructions. Never use demo or test mode with real data.

## Try a permission change

In **Administration**, create an L1 analyst with a unique password. Open the analyst's **Access** panel. Set SEARCH to **Revoke**, enter a reason and choose **Save access**. In the analyst's open browser, refocus or reload the console and confirm that search is unavailable. Under **Change history**, select **Restore previous access**, provide a reason and confirm. Verify that search returns. Use **SUSPENDED** for a reversible account block.

## Review an alert

Open **AI Triage**, select a group and inspect its individual alerts. Use **Analyze evidence**. Check the original records before recording a decision and reason. Grouping and local ranking work with the language model disabled. See the [operator guide](docs/AI_SOC_RELEASE.md) for a sample event, model configuration, MCP, test coverage and limits. The [permission matrix](docs/AI_SOC_PERMISSIONS.csv) lists default permissions per role before exceptions.

## Developer setup

On Linux or macOS, in the extracted folder with Python 3.12 available, run the following commands.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run_local.py
```

To rebuild the console after editing TypeScript, use `npm ci` and `npm run build` from the project root. Restart the local service. A separate Vite workflow and older deployment scripts remain in the repo. Older documents describe previous versions and may contain obsolete sample credentials or setup instructions. Use this README for this build.

## Existing installations

Stop the old service. Back up the database, configuration, event store and secrets together. Validate the upgrade with a private copy first. Keep the original backup offline for recovery. Do not overwrite a working installation with a fresh database. Rotate legacy shared credentials, review all administrators and grants, suspend unused demo accounts, then check analyst access per organization. Reauthenticate after upgrading. This release requires a matching active session for authenticated requests.
