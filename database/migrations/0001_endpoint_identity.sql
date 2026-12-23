BEGIN;

CREATE TABLE organizations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 160),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE endpoint_groups (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 160),
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, name)
);

CREATE TABLE enrollment_tokens (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    group_id uuid NOT NULL,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    max_uses integer NOT NULL DEFAULT 1 CHECK (max_uses BETWEEN 1 AND 1000),
    use_count integer NOT NULL DEFAULT 0 CHECK (use_count BETWEEN 0 AND max_uses),
    PRIMARY KEY (organization_id, id),
    FOREIGN KEY (organization_id, group_id) REFERENCES endpoint_groups,
    CHECK (expires_at > created_at)
);

CREATE TABLE endpoints (
    organization_id uuid NOT NULL REFERENCES organizations(id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    installation_id uuid NOT NULL,
    hostname text NOT NULL CHECK (char_length(btrim(hostname)) BETWEEN 1 AND 253),
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, id),
    UNIQUE (organization_id, installation_id)
);

CREATE TABLE endpoint_group_memberships (
    organization_id uuid NOT NULL,
    group_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    PRIMARY KEY (organization_id, group_id, endpoint_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES endpoint_groups,
    FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoints
);

CREATE TABLE endpoint_credentials (
    organization_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    credential_digest bytea NOT NULL UNIQUE CHECK (octet_length(credential_digest) = 32),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id, endpoint_id, id),
    FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoints,
    CHECK (expires_at > issued_at)
);

CREATE TABLE endpoint_heartbeats (
    organization_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    agent_version text NOT NULL CHECK (char_length(btrim(agent_version)) BETWEEN 1 AND 64),
    PRIMARY KEY (organization_id, endpoint_id),
    FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoints
);

CREATE TABLE endpoint_events (
    organization_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    event_id uuid NOT NULL,
    event_type text NOT NULL CHECK (char_length(btrim(event_type)) BETWEEN 1 AND 64),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    PRIMARY KEY (organization_id, endpoint_id, event_id),
    FOREIGN KEY (organization_id, endpoint_id) REFERENCES endpoints
);

CREATE INDEX endpoint_events_tenant_received_idx
    ON endpoint_events (organization_id, received_at DESC, endpoint_id, event_id);

COMMIT;
