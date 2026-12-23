BEGIN;

-- The API generates and hashes both secrets before calling this function.
-- No tenant identifier is accepted from the enrolling endpoint.
CREATE FUNCTION enroll_endpoint(
    p_token_digest bytea,
    p_installation_id uuid,
    p_hostname text,
    p_credential_digest bytea,
    p_credential_expires_at timestamptz
) RETURNS TABLE (organization_id uuid, endpoint_id uuid)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_organization_id uuid;
    v_group_id uuid;
    v_endpoint_id uuid;
BEGIN
    UPDATE public.enrollment_tokens AS token
    SET use_count = token.use_count + 1
    WHERE token.token_digest = p_token_digest
      AND token.revoked_at IS NULL
      AND token.expires_at > clock_timestamp()
      AND token.use_count < token.max_uses
    RETURNING token.organization_id, token.group_id INTO v_organization_id, v_group_id;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    INSERT INTO public.endpoints (organization_id, installation_id, hostname)
    VALUES (v_organization_id, p_installation_id, p_hostname)
    RETURNING id INTO v_endpoint_id;

    INSERT INTO public.endpoint_group_memberships (organization_id, group_id, endpoint_id)
    VALUES (v_organization_id, v_group_id, v_endpoint_id);

    INSERT INTO public.endpoint_credentials (
        organization_id, endpoint_id, credential_digest, expires_at
    )
    VALUES (v_organization_id, v_endpoint_id, p_credential_digest, p_credential_expires_at);

    RETURN QUERY SELECT v_organization_id, v_endpoint_id;
END;
$$;

REVOKE EXECUTE ON FUNCTION enroll_endpoint(bytea, uuid, text, bytea, timestamptz) FROM PUBLIC;

COMMIT;
