BEGIN;

CREATE TABLE public.scan_schedules (
    organization_id uuid PRIMARY KEY REFERENCES public.organizations(id),
    interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 5 AND 10080)
);

COMMIT;
