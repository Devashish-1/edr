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
