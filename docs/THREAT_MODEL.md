# ESP Phase 1 threat model

| Threat | Implemented control | Remaining validation or control |
| --- | --- | --- |
| Reuse of a limited enrollment token | Conditional update and atomic enrollment; rejects exhausted, revoked or expired tokens | Concurrent transaction test on networked PostgreSQL; API rate limiting and audit |
| Cross-tenant references | Composite foreign keys | API authorization and trusted tenant scoping for every query |
| Secret exposure | Database accepts only fixed-size digests; enrollment function not executable by PUBLIC | Service role provisioning, redacted logging, API secret generation and Windows secure storage |
| Credential or task replay | None end to end | Credential revocation; authenticated, expiring and idempotent allowlisted tasks |
| Tampered rule or update package | None | Verify signed manifests before activation; leave binary updates disabled until validated |
| Privileged endpoint action or sensitive collection | No agent or remote action implementation yet | Restricted local IPC, data minimization, explicit restoration authorization and firewall rollback tests |
