# Phase 1 development status

Phase 1 is in development. No endpoint has been enrolled and no installer has been built.

The supplied *Seqrite Endpoint Protection Technical Research*, sections 2.3–2.7 and 4, informs the user-mode scan, device, firewall, and reporting boundaries. Screenshot observations are functional references, not evidence of proprietary internals. ESP follows the five-phase roadmap in the project brief.

| Workstream | Status | Evidence or remaining work |
| --- | --- | --- |
| PostgreSQL endpoint identity and ingestion model | Tested locally | Three migrations and three SQL integration scripts passed using embedded PostgreSQL via PGlite. Networked PostgreSQL and concurrent requests are not yet verified. |
| Management API, login, enrollment, inventory and policy | Planned | No API or authentication implementation yet. |
| Windows agent and security engines | Planned | No agent, scan engine, or Windows integration yet. |
| Web console, desktop and tray | Planned | No UI yet. |
| Installer, deployment and end-to-end acceptance | Planned | No binaries, authorized VM run, or measurements yet. |

## Application integration slice

- The FastAPI service implements health, enrollment, authenticated heartbeat and an optional single-organization read-only endpoint list. Administrator login, RBAC, managed provisioning and operational policies are not implemented.
- The React console renders endpoint records from that read-only API without fabricated protection or inventory details. `npm run build` passed TypeScript and Vite production build.
- `python -m pytest -q` passed both tests with migrated PGlite exposed over loopback TCP: availability, enrollment, token reuse rejection, heartbeat, viewer access and endpoint revocation. Standalone PostgreSQL and browser end-to-end tests are unverified.
- The Rust client implements one enrollment and heartbeat execution. Cargo and the Windows linker were unavailable locally; a Windows CI build workflow was added but not run. No service, durable credential storage, installer, desktop app, security engine or Windows end-to-end validation yet.

## Identity and telemetry implementation boundaries

- Composite foreign keys reject cross-tenant relationships. They do not enforce read or write authorization. The API must derive tenant scope from authenticated identities and test cross-tenant access before exposing these tables.
- The second migration implements atomic token consumption and creation of the endpoint, credential and group membership. API integration, rate limiting, audit logging, credential rotation and revocation are still pending.
- Store digests of high-entropy random tokens and device credentials, never the plaintext. Revocation checks must cover both the credential and its endpoint.
- Heartbeats store the latest observation only. Connectivity history and retention are not implemented. Event IDs are unique per endpoint; ingestion must distinguish a retry from reuse of an ID with a different payload.
- The third migration records authenticated latest heartbeats and rejects expired credentials, revoked credentials and revoked endpoints. HTTP integration is pending.
- Windows data collection stays within the authorized user-mode Phase 1 scope. Report categories are not evidence that an engine is installed or active.

## Phase 2 readiness

See the [Phase 1 audit](docs/PHASE_1_AUDIT_REPORT.md) and [Phase 2 traceability matrix](docs/PHASE_2_REQUIREMENTS_TRACEABILITY.md). The remaining Phase 1 application and endpoint work prevents integration testing of Phase 2. Next foundation work is the management API, including secure service-role configuration, enrollment and heartbeat endpoints.

## Phase 3 groundwork

- File Share audit verified on the enrolled Windows workstation with agent 0.2.1. Detailed File Share success auditing is enabled, and the dedicated ESPAgent SID has read-only Security channel access; the account remains LocalService. The tenant dashboard and live API showed the source available with zero matching 5145 events at verification time. The dashboard does not change audit policy on other endpoints.

- Agent 0.2.0 in-place workstation upgrade verified after UAC approval. The service is Running and Automatic; the cloud API received its audit snapshot with 36 software entries and 13 present USB device nodes. The refreshed dashboard rendered Software, USB and PowerShell audit views. USB Hub3 event history is missing on this device, and LocalService is denied access to Security share checks. No policy changes were made to enable those channels.

- Audit API and Vercel categories are deployed. Rust agent 0.2.0 adds machine-wide software inventory, USB and keyboard device counts, and bounded Windows event IDs/timestamps for audited sources. The release, six Rust tests, three API tests, UI build and real Windows loopback smoke test passed; the smoke test observed 36 applications and eight source statuses, with USB Hub3 missing and Security share checks denied. Windows CI build and unsigned installer passed in run `51331131123`. Live workstation upgrade was launched but remained at the Windows UAC prompt at verification time; the previous service was left running.

- Fleet viewer update `df22a52` deployed to Render and Vercel. It adds viewer-token clipboard controls and masking, server-side device search and pagination, and endpoint-scoped categories. The browser test verified masking, an empty search, honest unavailable labels, and 25 network samples on the selected device page. SSH is a TCP/22 observation filter, not SSH authentication/session auditing. Software, kernel, terminal, USB, file transfer, installation/removal and restriction collectors are not implemented; keystrokes are not collected.

- Controlled restart verification passed on the Windows workstation: the service obtained a new PID, remained Automatic under LocalService, and the cloud dashboard showed a newer heartbeat for the same enrolled endpoint with machine health and network observations. Rust 4/4, SQL integration 4/4, API 3/3, and the Vite production build passed. Render readiness and the dashboard both returned HTTP 200; unauthenticated inventory returned HTTP 401. No full Windows reboot or uninstall was performed.

- Continuous staging monitoring is now installed on the authorized Windows workstation. The unsigned GitHub Actions installer returned success, the provisioned credential was persisted in the protected DPAPI state file, and `ESPAgent` was verified Running with Automatic startup under LocalService. The Vercel dashboard showed the online service with live machine health and network data, and Render readiness was HTTP 200 after external PostgreSQL access was blocked again. Full uninstall and reboot tests were not performed on this active deployment.

- Staging is live: Vercel serves the console at https://edr-eosin.vercel.app and Render serves the API at https://esp-management-api.onrender.com from GitHub commit `7d470f3`. Managed Render PostgreSQL was migrated with a separate API role, and external PostgreSQL access is blocked. Readiness remained HTTP 200 afterward.
- Real Windows agent smoke test passed over the public Render HTTPS origin, including enrollment, heartbeat, machine health, System/Application error counts and network observations. The Vercel browser displayed the data using the read-only viewer token; the API accepted CORS only for the configured Vercel origin in the tested preflights. The foreground test agent was stopped after validation; no always-on Windows service was installed.
- GitHub Actions Windows build and unsigned installer packaging succeeded in run `51288151855`. Full elevated installer lifecycle acceptance remains unverified. Render free PostgreSQL is temporary and is not a persistent production environment.

- Prepared split deployment: Render Docker Blueprint and provider port support; Vercel Vite project settings and a public HTTPS API-origin variable; exact-origin CORS for authorized viewer requests. Vite production build and three API tests passed locally, including approved and rejected origin preflights. The Render form is configured for the linked repository and free Docker compute, but no cloud resources were deployed; repository publication, Vercel verification and a migrated hosted PostgreSQL connection are still required.

- Added the native Rust Windows service with manual enrollment, DPAPI-protected service state, automatic startup after provisioning, and SCM shutdown handling. Installer source and Windows CI packaging were added; elevated service lifecycle and installer execution have not been validated here.
- Added real Windows uptime, physical-memory and available logical-processor telemetry to heartbeat and the tenant viewer. Prepared same-origin HTTPS deployment via Caddy, API and private PostgreSQL containers; no public host or second network has been validated.
- The updated unsigned release EXE built, all four Rust tests passed (including DPAPI), and the console production build passed. The real-machine foreground smoke test reported 32 socket observations, event counts and machine health to the dashboard API on loopback on the clean rerun. This session is not elevated; SCM install/start/stop were not exercised. Inno Setup download failed with a reset, and an alternate installation command was blocked by execution policy, so no setup EXE was generated.

- The Windows collector now uses native IP Helper and Event Log APIs from Rust. No shell commands are used by the agent. The dashboard displays the latest capped System/Application error counts without reading event messages. The local-only smoke harness exercises real Windows telemetry against an ephemeral database and the same API origin that serves the dashboard; it does not require a public deployment.
- Verified on the local Windows workstation: three Rust tests passed; the optimized release EXE built and `--check-local` returned 32 real socket samples. The live smoke test enrolled that EXE, received its heartbeat and event counts, and verified network observations linked to its endpoint ID through the dashboard's API origin. The React production build, four SQL integration scripts and two API tests also passed. This does not verify external HTTPS deployment, installer/service behavior, or browser rendering.

- Opt-in Windows foreground monitoring collects sampled TCP/UDP metadata via the Windows socket table and uses the enrolled device credential to post to the configured management origin. The central console refreshes tenant-scoped observations every 30 seconds. The API can optionally serve the built console from the same origin. No public host has been provisioned, and no Windows service, offline spool or wider host telemetry is implemented by this slice.

- The FastAPI agent API now persists authenticated network observations to the existing schema. It resolves endpoint scope from the device credential and distinguishes identical retries from conflicting reuse of an observation ID. All four SQL integration scripts and both API tests passed against migrated PGlite over loopback TCP. The Windows telemetry producer and network observation UI are not yet implemented.

- The [prior-phases audit](docs/PHASE_1_2_AUDIT_REPORT.md) and [Phase 3 traceability matrix](docs/PHASE_3_REQUIREMENTS_TRACEABILITY.md) document what can be tested and what depends on missing applications or lab infrastructure.
- The [connection-observation migration](database/migrations/0004_network_connection_observations.sql) distinguishes socket snapshots from OS connection events without adding packet payload storage.
- All four migrations and four integration scripts passed on embedded PostgreSQL via PGlite. Networked PostgreSQL, authenticated telemetry transport, live collection and enforcement remain unverified or unimplemented.
## Phase 5 dashboard foundation

- Implemented the 30-entry [navigation catalogue](apps/web-console/src/navigation.ts), expandable module search, routed fleet overview, and device/category investigation links. Unimplemented modules are not links. The existing viewer token, search, pagination and audit views remain in use.
- Added tenant-authenticated `GET /api/v1/fleet/overview` with database-backed status counts. The real Windows loopback smoke test verified one enrolled agent counted online; it also received 11 network observations and 36 software entries. A socket upload was interrupted during the run, so it did not prove full-batch delivery.
- Ran Vite/TypeScript build, 3 API tests, 4 SQL integration scripts, 6 Windows Rust tests, an optimized Windows agent build, and the local Windows smoke test. The initial database test attempt failed because the old temporary dependency directory no longer existed; it passed after provisioning fresh disposable dependencies.
- No new deployment or installer build in this session. The [feature matrix](FEATURE_MATRIX.md) separates staging telemetry from missing security engines. Next executable task: browser-route acceptance and a defensive file-scanning workflow on benign Windows fixtures.

## Batch 01: reliable Windows network reporting

- Added bounded SQLite buffering for Rust socket samples and a tenant-scoped, authenticated batch API. The API acknowledges stored records after commit and accepts identical retries without inserting duplicates.
- The Windows service uses a protected per-endpoint queue. Foreground collection can opt into persistence. Audit snapshots still use heartbeat reporting and are not buffered by this change.
- Created [spool.rs](apps/endpoint-agent/src/spool.rs) and added bundled SQLite through `rusqlite`. Updated the Rust entry point, socket observation type, service registration, Cargo manifest/lockfile, and Inno Setup version/cleanup. Updated FastAPI batch ingestion, its API tests, and the Windows integration harness. This increment did not add React components, dashboard routes, Windows collectors, or migrations.
- `cargo test` passed 7 Windows tests; `cargo build --release --locked` produced `apps/endpoint-agent/target/release/esp-agent.exe`. `npm run build` produced the console bundle. `pytest -q` passed 3 API tests; all 4 SQL integration scripts passed against a disposable PGlite database.
- The local Windows smoke test verified real heartbeat, machine health, 32 socket observations, 36 installed applications, and eight audit source statuses. After the first batch committed, the test proxy dropped its acknowledgment; the same 32 IDs were successfully replayed. The USB event channel was missing and Security event access was denied in that foreground test, so file-share collection was not verified in this run.
- No cloud deployment, elevated service reinstall, or installer compilation was performed. Next implementation task: expose network delivery health and queue depth on the authenticated endpoint detail view, then verify the new service version on an authorized remote Windows endpoint.

## Batch 02 checkpoint: in-place Windows deployment

- The unsigned 0.2.4 Setup package supports upgrading a recognized Windows installation without uninstalling or re-enrolling. The Rust service upgrade checks the registered executable path, stages the replacement, keeps a backup during startup, and attempts to restore the previous executable if replacement or startup fails. No DPAPI state or queue files are rewritten by the installer.
- Ran the elevated silent installer on the existing Windows workstation: exit code 0, encrypted enrollment state unchanged, installed executable matches the release hash, and `ESPAgent` is running. Eight Rust tests and the optimized executable and installer builds passed. Failure rollback, power-loss recovery, downgrade refusal, and clean install/uninstall have not been exercised locally.
- Updated the Windows build workflow to produce a package hash manifest and exercise a clean install/uninstall on a disposable runner. The new CI steps have not run yet. No cloud deployment was changed.
- Remaining Batch 02 scope: Tauri desktop and authenticated local IPC; administrator identity/RBAC, policy rollout and typed tasks; advanced telemetry processing; installer signing and broader lifecycle verification. The existing staging telemetry remains active; these unfinished features are not enabled by the installer upgrade.

### Batch 02 continuation

- Clean silent install and uninstall passed on the disposable Windows runner in [CI run 51537254367](https://github.com/Devashish-1/edr/actions/runs/51537254367). Setup left the unenrolled service stopped and manual, with no enrollment state created, and uninstall removed the service and binary.
- Added the first read-only Tauri desktop surface. It reads Windows Service Control Manager status with query-only access and requires no cloud connection or device credential. It does not report enrollment, protection status, or telemetry delivery as inferred from the service state.
- [CI run 51537645394](https://github.com/Devashish-1/edr/actions/runs/51537645394) built the native desktop executable and used it to verify the stopped service after clean setup, then passed the clean uninstall. The desktop window was not exercised in that headless run.
- Agent 0.2.5 applies a batch response only if it accounts for every sent ID exactly once. Explicit terminal conflicts no longer block the queue; up to 128 rejected IDs are retained locally without their payloads. Invalid, partial, and missing responses retain the whole pending batch. SQLite tests cover these cases.
- The 0.2.5 local smoke test confirmed seed enrollment, 32 real socket observations, Windows audit status, and replay of the same 32 IDs after a deliberately dropped acknowledgment. Production was not modified.

### Batch 02 policy checkpoint

- Added an organization-scoped pause/resume setting for socket telemetry, with a separate policy administrator credential and optimistic revision checks. The backend refuses new network ingest while paused. Updated agents receive the setting in the authenticated heartbeat response and retain it in SQLite, including across restarts. Heartbeat, machine health and Windows audit remain independent of the setting.
- The disposable database passed four SQL integration scripts and three API tests, including viewer and agent authorization rejection, stale write rejection, and response/ingest behavior while paused. Eight Rust tests passed, including persistence of the paused state across a queue reopen.
- The real Windows loopback smoke run reported machine health with zero network observations while paused; after the administrator resumed telemetry, the same agent reported 32 socket observations on a later heartbeat cycle.
- Not applied to the hosted database. Hosted rollout needs migration 0005 and API role grants first. This checkpoint does not implement policy assignment, a policy dashboard, typed administrative tasks, or the complete Batch 02 policy/telemetry scope.

## Batch 03 checkpoint: local hash matching

- Added a bounded, read-only SHA-256 scan of one explicitly selected file using an administrator-supplied JSON signature manifest. Match and no-match results are distinct; neither result represents independent malware classification. The scanner does not run, quarantine, or upload the file.
- The optimized Windows binary and eight existing Rust tests passed. A separate Windows smoke test verified a real on-disk harmless match against an independently calculated SHA-256, a no-match for different bytes, and rejection of a directory and an empty manifest. The smoke test is configured in Windows CI.
- Since this checkpoint, endpoint-local YARA-X, static heuristics, locally configured scheduled scans, and latest-result dashboard reporting were added. Signed rule updates, centrally managed scan schedules, and real-time scanning are not implemented.

## Batch 05 checkpoint: process identity for network observations

- The Windows socket collector now queries process creation times with
  [GetProcessTimes](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes)
  using query-only handles. The sampled PID comes from Windows
  [owner-PID socket tables](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable).
  Lookups are deduplicated per collection, and unavailable results stay absent.
- A creation time newer than the sample cutoff is rejected rather than attached
  to a potentially recycled PID. This is best-effort snapshot correlation, not
  a verified process lifecycle or parent/child timeline.
- The existing queue and authenticated ingest carry the optional start time.
  PostgreSQL already stores it; the inventory API and Network and ports view
  now expose it. Existing findings group by endpoint, PID, and known creation
  time; older data still shows its PID reuse limitation.
- Backend integration tests passed against a disposable PGlite database,
  including timestamp preservation through ingestion, listing and findings.
  Web and desktop frontend builds passed.
  Three isolated Windows collector tests passed, including a read-only native lookup
  on the actual test process and a live socket-table read without uploading.
- Remaining Batch 05 scope: process creation/exit event collectors, parent
  correlation, behavioral and ransomware evidence, canaries, encrypted backup
  and verified restore, policy/tasks, desktop IPC, and VM acceptance.

### Process inventory continuation

- Native [Tool Help snapshots](https://learn.microsoft.com/windows/win32/api/tlhelp32/nf-tlhelp32-createtoolhelp32snapshot)
  enumerate up to 256 processes. The agent reports executable basename, PID, and
  queryable creation time. It omits command lines, arguments, image paths, and memory.
- A parent PID is reported only when its process is present in the same snapshot
  and both queried start times support the parent being older than the child.
  This is snapshot evidence, not an authenticated process-creation event.
- The existing authenticated audit heartbeat stores the optional inventory in
  PostgreSQL without a schema migration. The dashboard exposes it under
  Devices → Process inventory and distinguishes missing and truncated reports.
  The API tests verify persistence and reject a relationship to a newer process.
- Deploy the updated API before rolling out an agent that sends the new field.
  Process creation/exit history, ETW/Sysmon, and the Batch 05 protection and
  recovery engines remain pending.
- Verification: four isolated native collector tests passed on Windows, six API
  tests passed on a disposable PGlite database, and the web build passed.

## Batch 06 checkpoint: Windows network interface snapshots

- Feature 27: the Windows agent uses [GetIfTable2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2)
  to read up to 64 logical and physical interface records. Reports include
  alias, index, operational state, MTU and cumulative receive/transmit bytes.
  The collector releases the Windows buffer and does not collect MAC addresses,
  packet payloads or DNS queries.
- Interface data rides the existing authenticated audit heartbeat and persists
  with the endpoint's latest snapshot in PostgreSQL. The dashboard shows the
  report under Devices → Network interfaces. The full unsigned 64-bit byte
  counts remain exact through the API and browser. No migration is needed.
- An isolated native Windows test read actual interfaces; six API tests passed
  against disposable PGlite, including persistence of the maximum counter and
  rejection of overflow. The web production build passed.
- This checkpoint is read-only and periodic. Historical bandwidth, interface
  change events, offline snapshot buffering, full service/VM acceptance, and
  firewall rule management, IDS/IPS enforcement and DNS security remain open.
  Deploy the updated API before upgrading agents that send this field.

### Batch 05: process audit, canary checks and local file recovery

- Process inventory includes a bounded recent history of Security events
  [4688](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4688)
  and [4689](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4689).
  It reports event IDs and timestamps only. ESP does not configure Windows audit
  policy or grant itself Security log access.
- File protection signals include [Defender Controlled Folder Access](https://learn.microsoft.com/en-us/defender-endpoint/evaluate-controlled-folder-access)
  audit and block events already generated by Windows. The agent does not enable
  CFA, block activity itself, or claim those events prove ransomware.
- For one explicitly designated canary, set `ESP_CANARY_PATH` to its absolute
  drive path and `ESP_CANARY_SHA256` to the trusted baseline hash in the agent
  process environment. The file must be readable by the agent and at most 64 KiB.
  On each audit sample ESP reports integrity status only, never the path, hash,
  or contents. This is polling, not an immediate filesystem trigger.
- On Windows, `esp-agent.exe --backup-file <source> <new-archive>` protects one
  regular file of up to 16 MiB with user-scoped [Windows DPAPI](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata).
  `esp-agent.exe --restore-file <archive> <new-output>` verifies the encrypted
  envelope and stored SHA-256 before publishing. The destination must support
  hard links (for example, NTFS); existing files are not overwritten. Restore
  normally needs the same Windows account and machine. This does not replace
  offline backups, and no user files are uploaded.
- Durable lifecycle history, independent ransomware behavior detection,
  off-device backup/key recovery, scheduling, centralized restoration, and
  full agent/service acceptance remain pending.
- Verification: canary tampering/missing and file backup/restore tests passed on
  Windows using disposable files, including no-overwrite and corrupt archive
  rejection. Six API tests and the web build passed. The host Security channel
  was not readable by the test account; Defender Operational was enabled.
