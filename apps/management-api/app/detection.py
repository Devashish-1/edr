"""Bounded, metadata-only network correlation for analyst review."""
from sqlalchemy import Connection, text
from uuid import UUID

SAMPLE_LIMIT = 2048


def network_findings(db: Connection, tenant: UUID, endpoint: UUID) -> dict:
    # Scan-like service discovery: https://attack.mitre.org/techniques/T1046/
    # Distinct-value correlation: https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html
    rows = db.execute(text("""
        WITH recent AS (
            SELECT observation_id, observed_at, remote_address, remote_port, process_id, process_started_at
            FROM public.network_connection_observations
            WHERE organization_id = :tenant AND endpoint_id = :endpoint
              AND observed_at BETWEEN now() - interval '5 minutes' AND now()
              AND transport = 'tcp' AND remote_address IS NOT NULL AND remote_port > 0
              AND process_id > 0
            ORDER BY observed_at DESC, observation_id
            LIMIT :probe_limit
        ), sample AS (
            SELECT * FROM recent ORDER BY observed_at DESC, observation_id LIMIT :sample_limit
        ), matches AS (
            SELECT 'destination-port-fanout' AS rule_id, process_id, process_started_at,
                   host(remote_address) AS target, count(DISTINCT remote_port) AS distinct_values,
                   min(observed_at) AS first_seen, max(observed_at) AS last_seen
            FROM sample GROUP BY process_id, process_started_at, remote_address
            HAVING count(DISTINCT remote_port) >= 15
            UNION ALL
            SELECT 'destination-host-fanout', process_id, process_started_at,
                   remote_port::text, count(DISTINCT remote_address),
                   min(observed_at), max(observed_at)
            FROM sample GROUP BY process_id, process_started_at, remote_port
            HAVING count(DISTINCT remote_address) >= 25
        )
        SELECT (SELECT count(*) FROM recent) AS sample_count,
               coalesce((
                   SELECT jsonb_agg(to_jsonb(ranked) ORDER BY distinct_values DESC, last_seen DESC,
                                    rule_id, process_id, process_started_at, target)
                   FROM (
                       SELECT * FROM matches ORDER BY distinct_values DESC, last_seen DESC,
                           rule_id, process_id, process_started_at, target LIMIT 20
                   ) AS ranked
               ), '[]'::jsonb) AS findings
    """), {"tenant": tenant, "endpoint": endpoint, "probe_limit": SAMPLE_LIMIT + 1,
           "sample_limit": SAMPLE_LIMIT}).mappings().one()
    return {
        "window_minutes": 5,
        "observations_evaluated": min(rows["sample_count"], SAMPLE_LIMIT),
        "sample_limited": rows["sample_count"] > SAMPLE_LIMIT,
        "findings": rows["findings"],
    }
