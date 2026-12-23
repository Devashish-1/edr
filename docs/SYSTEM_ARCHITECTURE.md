# ESP Phase 1 system architecture

The sequence below distinguishes the implemented database operation from the planned callers. The Windows endpoint never connects directly to PostgreSQL.

```mermaid
sequenceDiagram
    participant Agent as Windows agent (planned)
    participant API as Management API (planned)
    participant DB as PostgreSQL enrollment function
    Agent->>API: Enrollment token and installation metadata over validated HTTPS
    API->>DB: Token digest, installation identity and new credential digest
    DB->>DB: Consume token and persist endpoint, group and credential atomically
    DB-->>API: Tenant and endpoint identity, or no match
    API-->>Agent: Endpoint identity and per-device credential
```

The web console will call the management API using a distinct human identity. Agent authentication must derive tenant and endpoint from the device credential, never from an organization ID supplied in the request. The desktop and tray will communicate locally with the service through a restricted interface; they will not hold enrollment secrets or service credentials.

Phase 1 uses documented user-mode Windows integrations for telemetry, bounded scanning and managed firewall rules. Offline endpoints retain the last verified policy and a bounded event queue. Kernel and later-phase capabilities remain inactive.
