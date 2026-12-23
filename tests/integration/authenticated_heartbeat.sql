BEGIN;

DO $test$
DECLARE
    tenant uuid;
    device uuid;
    digest bytea := decode(repeat('a1', 32), 'hex');
    expired bytea := decode(repeat('b2', 32), 'hex');
BEGIN
    INSERT INTO organizations (name) VALUES ('Heartbeat tests') RETURNING id INTO tenant;
    INSERT INTO endpoints (organization_id, installation_id, hostname)
        VALUES (tenant, gen_random_uuid(), 'test-host') RETURNING id INTO device;
    INSERT INTO endpoint_credentials (
        organization_id, endpoint_id, credential_digest, issued_at, expires_at
    ) VALUES
        (tenant, device, digest, now(), now() + interval '1 hour'),
        (tenant, device, expired, now() - interval '2 hours', now() - interval '1 hour');

    IF record_endpoint_heartbeat(NULL, '1.0') OR record_endpoint_heartbeat(expired, '1.0') THEN
        RAISE EXCEPTION 'Unauthenticated heartbeat was accepted';
    END IF;
    IF NOT record_endpoint_heartbeat(digest, '1.0') OR NOT record_endpoint_heartbeat(digest, '1.1') THEN
        RAISE EXCEPTION 'Valid heartbeat was rejected';
    END IF;

    UPDATE endpoints SET revoked_at = now() WHERE organization_id = tenant AND id = device;
    IF record_endpoint_heartbeat(digest, '2.0') THEN
        RAISE EXCEPTION 'Revoked endpoint was accepted';
    END IF;
    UPDATE endpoints SET revoked_at = NULL WHERE organization_id = tenant AND id = device;
    UPDATE endpoint_credentials SET revoked_at = now() WHERE credential_digest = digest;
    IF record_endpoint_heartbeat(digest, '2.0') THEN
        RAISE EXCEPTION 'Revoked credential was accepted';
    END IF;
    IF NOT EXISTS (
        SELECT FROM endpoint_heartbeats
        WHERE organization_id = tenant AND endpoint_id = device AND agent_version = '1.1'
    ) THEN
        RAISE EXCEPTION 'Latest accepted heartbeat was not retained';
    END IF;
END;
$test$;

ROLLBACK;
