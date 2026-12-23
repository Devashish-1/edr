BEGIN;

CREATE FUNCTION record_endpoint_heartbeat(p_credential_digest bytea, p_agent_version text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_organization_id uuid;
    v_endpoint_id uuid;
    v_expires_at timestamptz;
    v_received_at timestamptz;
BEGIN
    SELECT credential.organization_id, credential.endpoint_id, credential.expires_at
    INTO v_organization_id, v_endpoint_id, v_expires_at
    FROM public.endpoint_credentials AS credential
    JOIN public.endpoints AS endpoint
      ON endpoint.organization_id = credential.organization_id
     AND endpoint.id = credential.endpoint_id
    WHERE credential.credential_digest = p_credential_digest
      AND credential.revoked_at IS NULL
      AND endpoint.revoked_at IS NULL
    FOR SHARE OF credential, endpoint;

    v_received_at := clock_timestamp();
    IF NOT FOUND OR v_expires_at <= v_received_at THEN
        RETURN false;
    END IF;

    INSERT INTO public.endpoint_heartbeats AS heartbeat (
        organization_id, endpoint_id, received_at, agent_version
    )
    VALUES (v_organization_id, v_endpoint_id, v_received_at, p_agent_version)
    ON CONFLICT (organization_id, endpoint_id) DO UPDATE
    SET received_at = EXCLUDED.received_at, agent_version = EXCLUDED.agent_version
    WHERE heartbeat.received_at <= EXCLUDED.received_at;

    RETURN true;
END;
$$;

REVOKE EXECUTE ON FUNCTION record_endpoint_heartbeat(bytea, text) FROM PUBLIC;

COMMIT;
