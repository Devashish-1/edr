# ESP development integration

This repository provides staging enrollment, heartbeat, read-only inventory and a Rust Windows service. It is not a production management console.

1. Apply the SQL migrations in filename order to a disposable PostgreSQL database. Provision an organization, a group and a short-lived enrollment token using an authorized database account. Store the SHA-256 digest of a randomly generated token with at least 32 bytes of entropy, not the plaintext. The API role needs explicit execute grants on the two agent functions and the table privileges required by those invoker functions.
2. Set `ESP_DATABASE_URL` to a SQLAlchemy PostgreSQL URL using the `postgresql+psycopg` driver. From the API directory install `requirements.txt` and run `python -m uvicorn app.main:create_app --factory`. Check `/health/ready` before trying enrollment. Use validated HTTPS outside loopback and do not publish the development service as a production API.
3. For local inventory only, set `ESP_VIEWER_ORGANIZATION_ID` to the provisioned organization UUID and `ESP_VIEWER_TOKEN` to a separate random secret of at least 32 characters. Restart the API. From the console directory run `npm ci` and `npm run dev`; enter the token in the console. This is a single-organization viewer, not administrator login or RBAC.
4. On a Windows Rust build host, run `cargo build --release` from the agent directory. Set `ESP_SERVER_URL` and `ESP_INSTALLATION_ID` (a UUID for the test installation). Supply the short-lived token on standard input. The executable enrolls, sends one heartbeat then exits. It does not persist the credential, and re-running with the same installation ID requires a separately provisioned test enrollment rather than reusing the consumed token.

For API integration tests, install pytest and httpx and set `ESP_TEST_DATABASE_URL` to a disposable, migrated database. Run `python -m pytest -q` from the API directory. Tests write enrollment data to that database.

## Install and provision the Windows service

Build the release agent and compile the Inno Setup definition at `installer/windows/ESP-Agent.iss`. The resulting setup is unsigned unless independently signed. It installs to Program Files and registers an initially manual Rust Windows service under LocalService. Installation does not enroll or start telemetry.

**Server operator:** Run `python scripts/issue_seed_link.py <management-https-origin> <organization-uuid> <group-uuid>` and supply the administrative database URL on standard input. Send the resulting link privately to one client. It expires after 15 minutes and can register only one installation. Issuance does not require giving the client database or dashboard access.

The separate **Enrollment admin** page (`/#/admin/enrollment`) can also issue links after server configuration. Set `ESP_PUBLIC_API_ORIGIN` to the public API's exact HTTPS origin (no trailing slash), `ESP_ENROLLMENT_ADMIN_GROUP_ID` to a group in `ESP_VIEWER_ORGANIZATION_ID`, and `ESP_ENROLLMENT_ADMIN_TOKEN` to a distinct random credential of at least 32 characters. Give the API database role `INSERT (organization_id, group_id, token_digest, expires_at, max_uses)` on `public.enrollment_tokens`. Do not put the credential in a `VITE_*` variable. Sign in with the enrollment admin credential once per browser tab to access inventory and generate seed links. The HTTPS API validates that credential, the current tab retains it in session storage until sign-out or tab closure, and issued links remain in memory only. Viewer and policy admin credentials cannot sign in here or issue links.

**Windows client (0.2.3+):** In elevated PowerShell, run `& "$env:ProgramFiles/ESP Agent/esp-agent.exe" --provision-service`, paste the full link when the executable reads standard input, and press Enter. The link is consumed by the agent, not opened in a browser. If `ESP_SERVER_URL` is set, the link must match that origin. Do not put the link on the command line or in logs. The agent stores its separate device credential encrypted with Windows machine DPAPI; the state file grants access only to Administrators, SYSTEM and LocalService.

Then run `& "$env:ProgramFiles/ESP Agent/esp-agent.exe" --start-service`. Successful startup switches the service to automatic start. Uninstall stops and unregisters the service and deletes protected local enrollment state. Revoke the endpoint server-side if it should no longer be trusted.

Starting with 0.2.4, run Setup directly over an existing Setup-managed installation to upgrade without re-enrolling. Setup stops the agent temporarily, replaces only the executable, and restarts it if it was running. The encrypted enrollment state and queue are not replaced. A stopped service remains stopped. Setup rejects downgrades based on the registered installer version. Use `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="<path>"` for managed deployments. If power loss interrupts an upgrade, do not uninstall; retain the enrollment state and the executable backup for recovery.
### Automatic Windows updates

Automatic updates are opt-in. Publish the Authenticode-signed Setup EXE at a stable,
direct HTTPS URL (no redirects or credentials). During the initial managed deployment,
pass both options to Setup:

    ESP-Setup-x64.exe /VERYSILENT /NORESTART /ESPUpdateUrl="https://packages.example.com/ESP-Setup-x64.exe" /ESPUpdatePublisherSha256=<64-hex-sha256-of-signer-certificate-DER>

For existing installations that already include the updater, an elevated administrator
can run the installed updater with `-Enable -PackageUrl <url> -PublisherSha256 <pin>`.
The pin hashes the publisher certificate, not the installer file. Each release must
have a higher Setup product version and be signed by that certificate. Publish each
new signed EXE at the same URL. For a publisher certificate rotation, reconfigure the
devices through your existing management channel before publishing with the new
certificate. Unsigned CI artifacts are not eligible.

The scheduled task checks daily with a staggered start and installs using the same
in-place Setup path. Run the installed updater with `-Disable` to remove the task;
uninstall also removes it.


## Local Windows desktop status

The separate Tauri build in `apps/endpoint-desktop` shows the local `ESPAgent` service state, including when the management server is unavailable. It uses query-only permissions and does not expose credentials or service controls. A running service alone does not mean the device is enrolled or reporting.

On a Windows build host with the MSVC Rust toolchain and WebView2, run `npm ci`, then `npm run build` from `apps/endpoint-desktop`. Run `cargo build --locked --release --manifest-path src-tauri/Cargo.toml` to build the executable in `src-tauri/target/release`. The agent Setup currently installs the service only; the desktop executable is a separate build artifact.

## Local SHA-256 signature scan

Run `esp-agent.exe --scan-file <signatures.json> <file>` with a manifest from a trusted administrator. The manifest is a JSON array of objects with `sha256` (64 hexadecimal digits) and `name` (a short label). The scanner reads one regular file up to 128 MiB and a manifest up to 1 MiB; it does not execute, upload, or quarantine the file. The JSON report distinguishes `signature_match` from `no_signature_match`. A no-match is not a clean verdict. Check the process exit code for input and scan failures; exit zero means the scan produced a report, not that the file is safe. This local command does not download or authenticate signature updates.

## Endpoint YARA and scheduled file scans

- Run `esp-agent.exe --detect-file <file> [yara-directory]` for YARA-X matches and static filename/format signals. Without a directory, it uses the [built-in ESP rules](rules/esp-static.yar). The command reads at most 16 MiB per file; a scan with no findings is not a clean verdict.
- Stage all 11 configured upstream sources with `node scripts/import-yara.mjs artifacts/yara-pilot` (Node 22+ and Git; use a new directory for each import). The importer fetches tracked `.yar`/`.yara` files at resolved commits and records each origin, commit, path, and download result in `sources.json`. Oversized files and HydraDragon rules marked upstream as excluded, removed, clean, or documentation are retained under `review/` and are not loaded by the endpoint. The importer does not fetch malware samples or convert other IOC formats. Review upstream licenses before redistribution, and test a pilot before using the resulting directory more widely.
- Before loading the directory, run `node scripts/verify-yara-pack.mjs artifacts/yara-pilot` to verify each listed file against its recorded Git blob ID and reject missing, modified, or unlisted rule files. This checks pack integrity against `sources.json`; it does not authenticate that manifest or guarantee YARA compilation.
- Each source compiles in its own YARA namespace. The scanner supplies `filename`, absolute `filepath`, and lowercase `extension` (including the dot) as local string variables. Files that rely on includes, unsupported modules, or rules defined in other files can still fail; valid rules from a partially compiling file can still run. The scan reports the number of sources with errors and logs which files need attention. Namespace names include the local filename, which maps to the upstream path in `sources.json`.
- For scheduling, place `esp-agent.scan.json` alongside the installed agent executable, in its administrator-controlled installation directory. The service checks for the file at startup and at the next scheduled run (every five minutes while absent). The service identity must be able to read the chosen files and rules; keep the rule directory administrator-controlled. For foreground monitoring use the same config via `ESP_SCAN_CONFIG`.

```json
{
  "interval_minutes": 60,
  "targets": ["C:\\ESP-Pilot\\fixture.txt"],
  "yara_directory": "C:\\ESP-Pilot\\rules"
}
```

Schedules accept 1–32 absolute paths across optional `targets` (files) and `directories` (recursive folder roots), and an interval of 5–10,080 minutes. Folder scans do not follow junctions or symlinks and are bounded to 256 files, 4,096 entries, 16 directory levels, and a 45-second scanning budget after rule compilation; the console marks incomplete coverage. This is not an exhaustive scan of the disk. Omit `yara_directory` to use only the ESP rules. One scan runs at a time, independently of heartbeat uploads. The console shows the latest result under **Protection → Antivirus and Antimalware → File scans**. Only counts and completion status are sent: file names, paths, hashes, contents, and rule matches stay local. The latest unsent result is stored in the agent SQLite spool and retried until the server acknowledges it, including after a service restart. Foreground monitoring needs a persistent spool file to retain it across restarts. Docker runs only the API and console; file scanning runs on the endpoint, and no new database migration is needed.

The next due time is saved with the scan summary. Restarting before that time keeps the existing interval; an overdue scan runs on the next scheduler poll. A backward clock adjustment cannot postpone the scan by more than one saved interval.

Central interval overrides are available from Enrollment admin after applying migration 0006, granting the API role SELECT, INSERT and UPDATE on public.scan_schedules, and setting ESP_SCAN_SCHEDULE_ENABLED=1. The enrollment admin can set an organization-wide interval from 5 to 10,080 minutes. Updated agents receive it with an authenticated heartbeat and apply it to their configured periodic scans; it does not activate scanning on an unconfigured endpoint or alter targets, rules, or removable-drive scans. The change does not interrupt an in-flight scan.

To enable background scans when Windows mounts a new removable drive, add `"scan_removable_on_insert": true` to the local scan configuration and restart the agent. Already-present drives establish a baseline rather than triggering a scan. Newly mounted drive letters that Windows classifies as removable share the bounded scheduled scan worker and its configured rules; they do not reset the normal scheduled due time. This does not cover external drives Windows classifies as fixed disks. The dashboard receives the latest aggregate scan result only; file paths and contents stay on the endpoint.

Run the same file and folder selection immediately with `esp-agent.exe --scan-config-now C:/ESP/esp-agent.scan.json`. It prints aggregate coverage plus per-attempt file paths, hashes and findings in local JSON. A failed file has no detection result, and files not attempted because of the scan limits are reflected in the coverage summary. This command does not change the service schedule or upload the report.

For a signed external rule file, replace `yara_directory` with `"signed_yara": {"source":"C:/ESP/rules.yar","signature":"C:/ESP/rules.sig","public_key":"C:/ESP/trusted-key.pub"}`. The detached signature is raw 64-byte IEEE P1363 ECDSA P-256/SHA-256 over the exact rule file bytes. The public key is a binary SEC1 encoded point; provision it and the schedule through an administrator-controlled path independently of the update. A signed rule source is compiled only after verification, and an invalid signature causes a configuration error rather than falling back to unsigned rules.

For automatic refresh at each scheduled scan, use `source_url` and `signature_url` instead of `source` and `signature`, for example `https://rules.example/esp.yar` and `https://rules.example/esp.sig`. Keep `public_key` as a local trusted file. Both URLs must use the same HTTPS origin and must return HTTP 200 without redirects. Downloads are bounded to 2 MiB for the rule and 64 bytes for the signature; the agent sends no enrollment credential. Publish matching rule and signature bytes together. Availability or verification failures report a scan configuration error and retry on the existing schedule error interval. No remote content is cached, and version rollback protection is not implemented.

**Installations and removals** shows the latest 128 observed changes to machine-wide registered software, with product name and version. The first complete inventory establishes the baseline; incomplete samples are not used to infer removals. This supplements Windows MSI event counts and does not capture portable apps, per-user installs, or changes that occur entirely between samples.

On Windows, the agent also reports aggregate antivirus and firewall health from Windows Security Center, which can include third-party providers. Use `esp-agent.exe --protection-status` to check those signals locally. The web console cannot change those settings. The desktop app opens the local Windows Security panels for virus/ransomware and firewall management.

## Central monitoring across networks

### Organization-wide network telemetry policy

Policy is off by default so this backend can deploy before migration. Apply `0005_telemetry_policy.sql`, give the API database role `SELECT, INSERT, UPDATE` on `public.telemetry_policies`, then set `ESP_TELEMETRY_POLICY_ENABLED=1`. To enable policy administration, also configure a dedicated `ESP_POLICY_ADMIN_TOKEN` (at least 32 random characters, different from the viewer token) and `ESP_POLICY_ADMIN_ORGANIZATION_ID`. Without both, the administrator routes are disabled. This is a scoped staging credential, not a full administrator identity system.

With the policy credential, `GET /api/v1/admin/telemetry-policy` returns the current revision. `PUT` to the same path with `{"network_enabled":false,"expected_revision":0}` pauses network telemetry if revision 0 is still current. Use `true` and the latest revision to resume. The backend rejects stale writes and stops accepting socket uploads while paused. An updated agent receives the flag on its next heartbeat, persists it in its queue database, and stops sampling and uploading sockets. Existing queued samples remain queued until resumed. Heartbeat, Windows audit, and machine health continue during the pause. No dashboard button is provided yet.

Agent 0.2.2 and later send socket observations through the authenticated batch API. The Windows service keeps up to 2,048 pending observations in a protected SQLite directory beside the binary. Foreground monitoring uses memory unless `ESP_EVENT_SPOOL` points to a private writable file. An interrupted upload is retried; the server can acknowledge records it already stored. Fresh service registration prepares the queue directory. If you replace just the binary in an existing service installation, run `--prepare-spool` elevated before restarting the service.

On a Windows test endpoint you administer, run the Rust executable with `--check-local` to query and print aggregate counts without enrolling or uploading anything. To enable central collection, run it with `--monitor-network` and provide an unused short-lived enrollment token as above. The foreground process calls the native Windows IP Helper API every 60 seconds and sends up to eight observations per TCP/UDP × IPv4/IPv6 table. Records contain socket addresses and ports, protocol, PID, and collection time. It does not capture packets, DNS names, or connection history between samples.

The same monitoring loop queries the Windows Event Log API for critical/error counts from the System and Application channels over the most recent five minutes (up to 100 per channel). It does not read event messages or collect the Security channel. The dashboard shows the latest successfully received counts and their receipt time. Missed samples are not buffered, and enrollment credentials remain in memory only.

Agent 0.2 reports a separate bounded audit snapshot. It enumerates machine-wide uninstall registry entries and counts present USB device nodes and keyboard devices visible to the agent session. Event categories query the preceding hour and report up to eight recent Windows event IDs/timestamps per source, without messages. These are Windows kernel System events, PowerShell engine lifecycle, USB Hub3, MSI installation/removal, AppLocker and Code Integrity blocks, and Security event 5145 **only** if that existing channel is readable. The agent does not enable auditing or broaden channel permissions. Event 5145 indicates a network share access check, not a completed transfer; keyboard collection never observes typed input.

**USB activity (agent 0.2.6+):** The agent compares present Windows USB device nodes about every three seconds while waiting between regular heartbeats. Changes are sent immediately when reachable and the dashboard USB view refreshes every three seconds. It does not need the USB Hub3 event channel. The starting device list is a baseline, not a batch of connect events. Only counts and timestamps are sent; device instance IDs stay local. The card keeps the latest 32 changes from the agent run. Very brief changes between polls, offline restarts, and physical device counts are not guaranteed. Other Windows log categories still use audit snapshots.

**Windows event timeline (agent 0.2.8+):** The fast loop polls the existing allowlisted event sources about every 12 seconds while waiting between regular heartbeats; the Windows events view refreshes every five seconds. Each sample shows up to eight recent event IDs/timestamps per source and its coverage state. Missing or unreadable channels remain unavailable. This is a sampled latest view, not durable event history, and no event message, file path, username, or script content is uploaded.

### File share audit coverage

On authorized Windows SMB hosts, use organizational policy to enable **Audit Detailed File Share**, and grant Security event log read access to the individual **ESPAgent service SID**. Keep the service on its restricted LocalService account and do not grant the shared LocalService account log access. This is a host policy; enrolling a device or opening the dashboard does not enable it. The **File share access** category is visible to the authorized organization viewer. Agent 0.2.1 can query Security events with read access even when it cannot read channel configuration.

For access outside the development LAN:

1. Build the console with `npm run build`. On the central host, configure `ESP_CONSOLE_DIR` to the built console directory and set the API database and read-only viewer variables described above.
2. Put the FastAPI server behind a trusted HTTPS reverse proxy or managed web service on a public DNS hostname, keeping PostgreSQL private. Route the console and `/api/` through the same HTTPS origin. Verify `/health/ready` before enrolling.
3. Set each authorized endpoint's `ESP_SERVER_URL` to that HTTPS origin. The agent initiates outbound HTTPS; no inbound endpoint port or same-LAN connection is required. Networks that block outbound access to the server must allow it or use a suitable organizational proxy.
4. Open the HTTPS origin from an administrator's browser and load the inventory with the read-only viewer token. The console refreshes endpoint and sampled connection data every 30 seconds while it is open.

This is deployment configuration guidance, not a provisioned cloud service. The viewer is a single-tenant development credential. Administrator authentication, retention enforcement and elevated installation/service acceptance tests are still required before production rollout.

The supplied Compose setup builds the console and API into one image, keeps PostgreSQL off public ports, and places Caddy in front of the API. On a host you control with Docker Compose, point DNS at the host and allow inbound 80/443. Set `ESP_HTTPS_HOSTNAME`, `ESP_DATABASE_PASSWORD` (database bootstrap password), `ESP_DATABASE_URL`, `ESP_VIEWER_ORGANIZATION_ID`, and `ESP_VIEWER_TOKEN` through a protected environment file or your secret manager. Start the database first with `docker compose up -d db`. For the runtime URL provision a separate PostgreSQL login, grant only the function and table privileges required by the API, and point its URL at the internal `db` hostname. Initialize the organization and enrollment token using the administrative connection. Then run `docker compose up -d --build` and verify the HTTPS readiness route. The migration mount initializes **new** volumes only; existing databases need explicit migration application.

To verify from another network, open that HTTPS origin from a separate connection, start an authorized enrolled agent there, and confirm a fresh heartbeat, machine health, and network observations on the viewer. Do not count a local loopback smoke test as remote validation.

### Render API and Vercel console

Use the root Render Blueprint for a free **development** Docker web service. Set `ESP_DATABASE_URL` to an existing, migrated PostgreSQL runtime connection, then set the viewer organization and its separate read-only token. The blueprint does not create or migrate a database. Confirm `/health/ready` after provisioning; the Render platform uses `/health/live` to distinguish an application startup from an unconfigured database.

Import the repository into Vercel with Root Directory set to `apps/web-console`. Set `VITE_ESP_API_ORIGIN` to the Render HTTPS origin, and set Render's `ESP_FRONTEND_ORIGIN` to the exact Vercel production HTTPS origin (no path or trailing slash). Redeploy after changing the Vite variable. Never put the viewer token, enrollment token, or database URL in a `VITE_*` variable. Agents send directly to the Render origin, not to Vercel. Unauthenticated viewer requests must still be rejected after CORS is enabled.

For a local real-machine integration check, build the release agent and web console first. Set `ESP_TEST_NODE_MODULES` to a directory containing the `@electric-sql/pglite` and `@electric-sql/pglite-socket` packages, then run `node tests/integration/windows-live-smoke.mjs` from the repository root. The check runs the release agent against a disposable loopback API and in-memory database, verifies dashboard data linkage, and shuts down the processes. It does not generate fake socket or log observations and does not send telemetry to any external host.
