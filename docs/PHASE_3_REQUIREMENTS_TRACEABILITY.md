# Phase 3 requirements traceability

| Brief sections | Scope | Dependency and acceptance evidence | Status |
| --- | --- | --- | --- |
| 9–13, 51, 67, 74 | Firewall policy, app scoping, integrity and containment | Authenticated policy channel and Windows agent; prove apply, drift detection and rollback without changing unrelated rules or losing management connectivity | Planned |
| 14–17, 52, 79–81 | Connection, flow and protocol telemetry | Authenticated Windows collector and ingestion API; verify IPv4/IPv6 observations and distinguish snapshots, OS events and measured counters | Connection storage tested locally; collection and API planned |
| 18–25, 68–73, 82–83 | IDS, reputation, threat hunting and response | Authorized sensor, authenticated ingestion and incident pipeline; verify normalized alerts and rule provenance on benign fixtures | Planned |
| 26–39 | DNS, web and browser protections | Managed resolver and compatible browser integration; validate policy decisions, rollback and privacy on authorized clients | Planned |
| 40–50 | Email and TLS | Authorized mail and TLS providers; test attachment verdicts, metadata assessment and policy boundaries | Planned; infrastructure required for live validation |
| 53–66 | Wireless, VPN, posture and identity-aware access | Windows agent, authorized gateway and identity provider; test posture rejection, policy revocation and protected-resource access | Planned; infrastructure required for live validation |
| 75–78, 84–95 | Interfaces, offline behavior, governance, packaging, tests and reporting | Deployable product and authorized lab; verify real telemetry, retention, recovery and measured overhead | Planned |

The Phase 3 connection schema stores only endpoint-scoped TCP/UDP metadata and its source. It does not store packet payloads, URLs, byte counts, or capture data. Composite keys constrain stored relationships but do not authorize queries. Retention and authenticated ingestion are prerequisites to deployment.
