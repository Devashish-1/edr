# Phase 1 requirements traceability

Initial coverage from the project brief and supplied Seqrite research. This is a workstream-level baseline, not a complete mapping of the reference product.

| Brief scope | Research area | Dependency | Acceptance evidence | Status |
| --- | --- | --- | --- | --- |
| §§13, 16, 48: tenant, group and endpoint enrollment | Central fleet management | PostgreSQL and authenticated API | Atomic token use, group association, credential creation and revocation | Database transaction tested; API pending |
| §§17–23, 35, 47: heartbeat, inventory and offline telemetry | System Explorer and structured reports | Windows user-mode APIs, SQLite and ingestion API | Real VM telemetry, disconnected buffering and deduplicated replay | Planned |
| §§24–33: scans, signatures, YARA, quarantine and exclusions | Scanner, Scan Scheduler, AntiMalware and Quarantine | Windows agent, scanner and signed rules | Benign match and clean-file handling; controlled quarantine and restoration | Planned |
| §§34, 36–37: firewall, USB and autorun | Firewall Protection and External Drives | Documented Windows firewall and device APIs | Managed rule apply and rollback; removable-media scan on authorized VM | Planned |
| §§38–53: centralized management, desktop, reporting and updates | Settings, Tools and Reports | Agent, API, RBAC and console | Policy acknowledgment, real reports and verified update manifest | Planned |
| §§57–60: installer and end-to-end verification | Windows deployment | Windows toolchain and authorized VM | Actual install, enrollment, policy, scan, recovery and uninstall | Planned |

Screenshot observations establish visible functionality only. Claimed proprietary drivers and internals are hypotheses and are not used as implementation specifications.
