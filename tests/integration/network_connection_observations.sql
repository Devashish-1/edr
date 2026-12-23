BEGIN;

DO $test$
DECLARE
    tenant uuid;
    other_tenant uuid;
    device uuid;
    observation uuid := gen_random_uuid();
BEGIN
    INSERT INTO organizations (name) VALUES ('Network test') RETURNING id INTO tenant;
    INSERT INTO organizations (name) VALUES ('Other tenant') RETURNING id INTO other_tenant;
    INSERT INTO endpoints (organization_id, installation_id, hostname)
        VALUES (tenant, gen_random_uuid(), 'test-host') RETURNING id INTO device;

    INSERT INTO network_connection_observations (
        organization_id, endpoint_id, observation_id, observed_at, observation_source,
        transport, local_address, local_port, remote_address, remote_port
    ) VALUES
        (tenant, device, observation, now(), 'socket_snapshot', 'tcp', '192.0.2.1', 443, NULL, NULL),
        (tenant, device, gen_random_uuid(), now(), 'os_connection_event', 'udp', '2001:db8::1', 50000, '2001:db8::2', 53);

    BEGIN
        UPDATE network_connection_observations SET organization_id = other_tenant
        WHERE observation_id = observation;
        RAISE EXCEPTION 'Cross-tenant observation was accepted';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    BEGIN
        UPDATE network_connection_observations SET local_port = 65536
        WHERE observation_id = observation;
        RAISE EXCEPTION 'Invalid port was accepted';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    BEGIN
        UPDATE network_connection_observations SET local_address = '192.0.2.0/24'
        WHERE observation_id = observation;
        RAISE EXCEPTION 'Network prefix was accepted as a host address';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    BEGIN
        UPDATE network_connection_observations SET remote_port = 53
        WHERE observation_id = observation;
        RAISE EXCEPTION 'Remote port without an address was accepted';
    EXCEPTION WHEN check_violation THEN
        NULL;
    END;

    BEGIN
        INSERT INTO network_connection_observations
        SELECT * FROM network_connection_observations WHERE observation_id = observation;
        RAISE EXCEPTION 'Duplicate observation was accepted';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;
END;
$test$;

ROLLBACK;
