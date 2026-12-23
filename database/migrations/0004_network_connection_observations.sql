BEGIN;

CREATE TABLE network_connection_observations (
    organization_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    observed_at timestamptz NOT NULL CHECK (isfinite(observed_at)),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    observation_source text NOT NULL CHECK (
        observation_source IN ('socket_snapshot', 'os_connection_event')
    ),
    transport text NOT NULL CHECK (transport IN ('tcp', 'udp')),
    local_address inet NOT NULL CHECK (
        masklen(local_address) = CASE family(local_address) WHEN 4 THEN 32 ELSE 128 END
    ),
    local_port integer NOT NULL CHECK (local_port BETWEEN 0 AND 65535),
    remote_address inet CHECK (
        masklen(remote_address) = CASE family(remote_address) WHEN 4 THEN 32 ELSE 128 END
    ),
    remote_port integer CHECK (remote_port BETWEEN 0 AND 65535),
    process_id bigint CHECK (process_id BETWEEN 0 AND 4294967295),
    process_started_at timestamptz CHECK (isfinite(process_started_at)),
    PRIMARY KEY (organization_id, endpoint_id, observation_id),
    FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoints,
    CHECK ((remote_address IS NULL) = (remote_port IS NULL)),
    CHECK (remote_address IS NULL OR family(remote_address) = family(local_address)),
    CHECK (process_started_at IS NULL OR (process_id IS NOT NULL AND process_started_at <= observed_at))
);

CREATE INDEX network_observations_tenant_time_idx
    ON network_connection_observations (organization_id, observed_at DESC, endpoint_id, observation_id);

COMMIT;
