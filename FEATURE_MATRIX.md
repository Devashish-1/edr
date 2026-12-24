# ESP feature status

The current release is a staging telemetry system, not a prevention product or commercial release candidate. Navigation catalogue entries do not confer capability.

## Batch 01 checkpoint

| ID | Feature and source | Frontend / backend / agent / database | Verification and remaining gaps |
| --- | --- | --- | --- |
| 01 | Dashboard and navigation ([console](apps/web-console/src/main.tsx), [catalogue](apps/web-console/src/navigation.ts)) | Routed fleet and endpoint views; fleet counts come from the API and database; no agent changes needed. | Production bundle builds. Browser acceptance, administrator sessions, and RBAC remain open. |
| 02 | Backend and API ([FastAPI](apps/management-api/app/main.py)) | Existing API exposes fleet, endpoint and audit data; authenticated batch ingestion writes to the existing observation schema. | API and SQL integration tests pass against disposable PostgreSQL-compatible PGlite. Production PostgreSQL validation and retention remain open. |
| 03 | Native endpoint agent ([service](apps/endpoint-agent/src/service.rs), [queue](apps/endpoint-agent/src/spool.rs)) | Rust service and native collectors; local SQLite holds pending network samples before upload. | Windows unit tests pass. The updated installer and queue permissions still need an elevated install and upgrade test. |
| 04 | Enrollment and communication ([agent client](apps/endpoint-agent/src/main.rs), [API](apps/management-api/app/main.py)) | Existing authenticated enrollment and heartbeat; batch commit and replay handling; credentials remain separate from dashboard access. | Local API tests pass. Remote HTTPS acceptance for 0.2.2, certificate lifecycle, and typed task delivery remain open. |
| 05 | Inventory and monitoring ([audit collector](apps/endpoint-agent/src/audit.rs), [network collector](apps/endpoint-agent/src/network.rs)) | Host health and bounded audit snapshots reach the endpoint view; socket samples persist in the observation schema. | Native collectors tested on Windows. Coverage is limited to supported, readable sources; no new collector or fleet-wide audit policy was added. |

## Existing staging capabilities

| Capability | Status | Evidence and limitations |
| --- | --- | --- |
| Windows agent and SCM service | Runtime verified | Rust service, DPAPI enrollment state, and controlled restart exercised on an authorized Windows workstation. |
| Enrollment, heartbeat and endpoint identity | Integration verified | FastAPI and PostgreSQL; HTTPS staging enrollment and heartbeat verified. Console viewer credential remains read-only and single-tenant. |
| Endpoint inventory and investigation | Partially implemented | Host identity, health, network snapshots and bounded audit categories. No continuous capture or general EDR timeline. |
| Socket observation delivery | Implemented locally | Bounded SQLite queue and authenticated, idempotent batch upload. Does not buffer the separate audit snapshot. |
| Fleet overview and route-based console | Build verified | Tenant-scoped aggregate API and navigation for operational telemetry views. Disabled catalogue items expose no operational controls. |
| File-share auditing | Runtime verified, host-dependent | Collects authorized Windows 5145 event IDs/timestamps only. No file contents, general transfer accounting, or fleet policy enforcement. |
| Deployment, installer and automated checks | Build verified | Vercel/Render staging, unsigned Inno Setup CI, Rust/API/SQL checks. Signing, upgrade and multi-host acceptance remain incomplete. |
| Antivirus and YARA | Partial | File scans use YARA-X and static heuristics; endpoints can schedule an explicit file list and report aggregate results. The dashboard shows Windows antivirus health, not an ESP real-time antivirus engine. |
| Firewall | Health monitoring | The dashboard reports Windows Security Center firewall health. Local policy remains controlled by Windows; ESP does not push firewall rules. |
| Quarantine, continuous EDR, and ransomware enforcement | Missing | ESP does not block or quarantine files. The desktop opens existing Windows Security controls; it does not replace them. |
| Device control, DLP, vulnerabilities and patching | Missing | USB and software inventory do not implement control, DLP or vulnerability assessment. |
| SIEM, SOAR, policy administration, desktop and drivers | Missing | No functional source for those products or integrations. |
| AI, commercial entitlements, signing and recovery validation | Missing | No validated model, commercial readiness, or signed driver release. |
