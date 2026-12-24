BEGIN;

CREATE TABLE public.telemetry_policies (
    organization_id uuid PRIMARY KEY REFERENCES public.organizations(id),
    revision integer NOT NULL CHECK (revision > 0),
    network_enabled boolean NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

COMMIT;
