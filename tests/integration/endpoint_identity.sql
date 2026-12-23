-- Run after applying the migration to a fresh, disposable PostgreSQL database.
BEGIN;

DO $test$
DECLARE
    tenant_a uuid;
    tenant_b uuid;
    group_a uuid;
    endpoint_b uuid;
    event uuid := gen_random_uuid();
BEGIN
    INSERT INTO organizations (name) VALUES ('Test A') RETURNING id INTO tenant_a;
    INSERT INTO organizations (name) VALUES ('Test B') RETURNING id INTO tenant_b;
    INSERT INTO endpoint_groups (organization_id, name)
        VALUES (tenant_a, 'Workstations') RETURNING id INTO group_a;
    INSERT INTO endpoints (organization_id, installation_id, hostname)
        VALUES (tenant_b, gen_random_uuid(), 'test-host') RETURNING id INTO endpoint_b;

    BEGIN
        INSERT INTO endpoint_group_memberships VALUES (tenant_a, group_a, endpoint_b);
        RAISE EXCEPTION 'Cross-tenant membership unexpectedly accepted';
    EXCEPTION WHEN foreign_key_violation THEN
        NULL;
    END;

    INSERT INTO endpoint_events (organization_id, endpoint_id, event_id, event_type, occurred_at, payload)
        VALUES (tenant_b, endpoint_b, event, 'test', now(), '{}');

    BEGIN
        INSERT INTO endpoint_events (organization_id, endpoint_id, event_id, event_type, occurred_at, payload)
            VALUES (tenant_b, endpoint_b, event, 'test', now(), '{}');
        RAISE EXCEPTION 'Duplicate endpoint event unexpectedly accepted';
    EXCEPTION WHEN unique_violation THEN
        NULL;
    END;
END
$test$;

ROLLBACK;
