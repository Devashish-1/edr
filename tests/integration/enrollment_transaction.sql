BEGIN;

DO $test$
DECLARE
    tenant uuid;
    target_group uuid;
    installation uuid := gen_random_uuid();
    endpoint uuid;
    token bytea := decode(repeat('ab', 32), 'hex');
    credential bytea := decode(repeat('cd', 32), 'hex');
    deadline timestamptz := clock_timestamp() + interval '1 hour';
BEGIN
    INSERT INTO organizations (name) VALUES ('Enrollment test') RETURNING id INTO tenant;
    INSERT INTO endpoint_groups (organization_id, name)
        VALUES (tenant, 'Workstations') RETURNING id INTO target_group;
    INSERT INTO enrollment_tokens (organization_id, group_id, token_digest, expires_at)
        VALUES (tenant, target_group, token, deadline);

    BEGIN
        PERFORM enroll_endpoint(token, installation, 'test-host', credential, now());
        RAISE EXCEPTION 'Invalid credential expiration unexpectedly accepted';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    SELECT enrolled.endpoint_id INTO STRICT endpoint
    FROM enroll_endpoint(token, installation, 'test-host', credential, deadline) AS enrolled
    WHERE enrolled.organization_id = tenant;

    IF NOT EXISTS (
        SELECT FROM endpoint_group_memberships
        WHERE organization_id = tenant AND group_id = target_group AND endpoint_id = endpoint
    ) OR NOT EXISTS (
        SELECT FROM endpoint_credentials
        WHERE organization_id = tenant AND endpoint_id = endpoint AND credential_digest = credential
    ) THEN
        RAISE EXCEPTION 'Enrollment did not persist the group and credential';
    END IF;

    IF EXISTS (SELECT FROM enroll_endpoint(token, gen_random_uuid(), 'another-host', credential, deadline)) THEN
        RAISE EXCEPTION 'Single-use token was accepted twice';
    END IF;
END;
$test$;

ROLLBACK;
