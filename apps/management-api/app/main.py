import json
import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import compare_digest, token_urlsafe
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, StringConstraints, model_validator
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from .detection import network_findings
from .hardening import ApiHardening
from .network import NetworkObservation, store_observation


class Enrollment(BaseModel):
    model_config = ConfigDict(extra="forbid")
    installation_id: UUID
    hostname: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]
    token: SecretStr


class EnrolledEndpoint(BaseModel):
    organization_id: UUID
    endpoint_id: UUID
    credential: str
    expires_at: datetime


class EventLogSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    system_critical_errors: Annotated[int, Field(strict=True, ge=0, le=100)]
    application_critical_errors: Annotated[int, Field(strict=True, ge=0, le=100)]


class MachineHealth(BaseModel):
    model_config = ConfigDict(extra="forbid")
    memory_total_bytes: Annotated[int, Field(strict=True, gt=0, le=2**63 - 1)]
    memory_available_bytes: Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)]
    uptime_seconds: Annotated[int, Field(strict=True, ge=0, le=2**63 - 1)]
    logical_processors: Annotated[int, Field(strict=True, ge=1, le=65535)]


class InstalledSoftware(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(min_length=1, max_length=160)]
    version: Annotated[str, StringConstraints(max_length=64)]


class SoftwareChange(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["installed", "uninstalled"]
    software: InstalledSoftware
    observed_at: Annotated[int, Field(strict=True, ge=0, le=253402300799)]


class WindowsAuditEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: Annotated[int, Field(strict=True, ge=0, le=65535)]
    occurred_at: Annotated[int, Field(strict=True, ge=0, le=253402300799)]


class AuditSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["kernel", "terminal", "usb", "file_shares", "install", "remove", "applocker", "code_integrity", "process_lifecycle", "controlled_folder_access"]
    state: Literal["available", "disabled", "access_denied", "missing", "unavailable"]
    count: Annotated[int, Field(strict=True, ge=0, le=100)] | None
    recent: Annotated[list[WindowsAuditEvent], Field(max_length=8)]

    @model_validator(mode="after")
    def validate_count(self):
        if (self.state == "available") != (self.count is not None):
            raise ValueError("Only an available source can supply a count")
        if len(self.recent) > (self.count or 0):
            raise ValueError("The sample cannot exceed the source count")
        return self


class ProcessInventoryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pid: Annotated[int, Field(strict=True, ge=1, le=2**32 - 1)]
    name: Annotated[str, StringConstraints(min_length=1, max_length=260)]
    started_at: AwareDatetime | None
    parent_pid: Annotated[int, Field(strict=True, ge=1, le=2**32 - 1)] | None


class ProcessInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    processes: Annotated[list[ProcessInventoryEntry], Field(max_length=256)]
    truncated: bool

    @model_validator(mode="after")
    def validate_relationships(self):
        by_pid = {process.pid: process for process in self.processes}
        if len(by_pid) != len(self.processes):
            raise ValueError("Duplicate PID in process inventory")
        for process in self.processes:
            if process.parent_pid is not None:
                parent = by_pid.get(process.parent_pid)
                if not parent or not parent.started_at or not process.started_at or parent.started_at >= process.started_at:
                    raise ValueError("Parent must be an older process in the same snapshot")
        return self


InterfaceCounter = Annotated[str, StringConstraints(pattern=r"^(0|[1-9][0-9]{0,19})$")]


class NetworkInterface(BaseModel):
    model_config = ConfigDict(extra="forbid")
    index: Annotated[int, Field(strict=True, ge=0, le=2**32 - 1)]
    alias: Annotated[str, StringConstraints(max_length=257)]
    status: Literal["up", "down", "other"]
    mtu: Annotated[int, Field(strict=True, ge=0, le=2**32 - 1)]
    received_bytes: InterfaceCounter
    sent_bytes: InterfaceCounter

    @model_validator(mode="after")
    def validate_counter_range(self):
        if max(int(self.received_bytes), int(self.sent_bytes)) > 2**64 - 1:
            raise ValueError("Interface counters must fit in unsigned 64 bits")
        return self


class NetworkInterfaceSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interfaces: Annotated[list[NetworkInterface], Field(max_length=64)]
    truncated: bool


class CanaryStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["intact", "changed", "missing", "unavailable", "invalid_configuration"]


class MachineAudit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    software: Annotated[list[InstalledSoftware], Field(max_length=256)] | None
    software_truncated: bool
    process_inventory: ProcessInventory | None = None
    network_interfaces: NetworkInterfaceSnapshot | None = None
    process_activity: AuditSource | None = None
    protected_folder_activity: AuditSource | None = None
    canary: CanaryStatus | None = None
    software_changes: Annotated[list[SoftwareChange], Field(max_length=128)] | None = None
    keyboard_devices: Annotated[int, Field(strict=True, ge=0, le=2048)] | None
    usb_device_nodes: Annotated[int, Field(strict=True, ge=0, le=131072)] | None
    sources: Annotated[list[AuditSource], Field(max_length=8)]

    @model_validator(mode="after")
    def validate_security_event_sources(self):
        expected = (
            (self.process_activity, "process_lifecycle", {4688, 4689}),
            (self.protected_folder_activity, "controlled_folder_access", {1123, 1124, 1127, 1128}),
        )
        for report, source, event_ids in expected:
            if report is not None and (
                report.source != source or any(event.event_id not in event_ids for event in report.recent)
            ):
                raise ValueError("Unexpected security event source or event ID")
        return self

    @model_validator(mode="after")
    def validate_sources(self):
        if len({row.source for row in self.sources}) != len(self.sources):
            raise ValueError("Each Windows audit source must be unique")
        return self


ScanCount = Annotated[int, Field(strict=True, ge=0, le=256)]
RuleSourceCount = Annotated[int, Field(strict=True, ge=0, le=8193)]


class FileScanSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    completed_at: Annotated[int, Field(strict=True, ge=0, le=253402300799)]
    targets: ScanCount
    scanned: ScanCount
    failed: ScanCount
    yara_hits: ScanCount
    heuristic_hits: ScanCount
    yara_sources_loaded: RuleSourceCount
    yara_sources_with_errors: RuleSourceCount
    configuration_error: Annotated[bool, Field(strict=True)]
    selection_limited: Annotated[bool, Field(strict=True)] = False

    @model_validator(mode="after")
    def validate_totals(self):
        if self.scanned + self.failed != self.targets or max(self.yara_hits, self.heuristic_hits) > self.scanned:
            raise ValueError("Scan totals are inconsistent")
        if self.configuration_error:
            if self.targets or self.yara_sources_loaded or self.yara_sources_with_errors:
                raise ValueError("A configuration error cannot report scanned targets or rule sources")
        elif not self.yara_sources_loaded:
            raise ValueError("A scan must report at least one rule source")
        if self.yara_sources_loaded + self.yara_sources_with_errors > 8193:
            raise ValueError("Too many rule sources")
        return self


ProtectionHealth = Literal["healthy", "needs_attention", "snoozed", "not_monitored", "unavailable"]


class ProtectionStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    antivirus: ProtectionHealth
    firewall: ProtectionHealth


class ScanScheduleChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    interval_minutes: Annotated[int, Field(ge=5, le=10080)]


class UsbChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    observed_at: Annotated[int, Field(ge=0, le=253402300799)]
    connected: Annotated[int, Field(ge=0, le=262144)]
    disconnected: Annotated[int, Field(ge=0, le=262144)]


class UsbActivity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recent: Annotated[list[UsbChange], Field(min_length=1, max_length=32)]


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_version: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    event_log_summary: EventLogSummary | None = None
    machine_health: MachineHealth | None = None
    machine_audit: MachineAudit | None = None
    usb_activity: UsbActivity | None = None
    event_timeline: Annotated[list[AuditSource], Field(min_length=1, max_length=8)] | None = None
    file_scan: FileScanSummary | None = None
    protection: ProtectionStatus | None = None


class EndpointSummary(BaseModel):
    endpoint_id: UUID
    hostname: str
    agent_version: str | None
    last_seen: datetime | None
    status: str
    event_log_summary: EventLogSummary | None
    event_log_reported_at: datetime | None
    machine_health: MachineHealth | None
    machine_health_reported_at: datetime | None
    file_scan: FileScanSummary | None = None
    protection: ProtectionStatus | None = None
    protection_reported_at: datetime | None = None


class MachineAuditSnapshot(BaseModel):
    audit: MachineAudit
    reported_at: datetime


class TelemetryPolicyChange(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    network_enabled: bool
    expected_revision: Annotated[int, Field(ge=0, lt=2**31 - 1)]


def credential_digest(value: str) -> bytes:
    return sha256(value.encode("utf-8")).digest()


def unauthorized() -> HTTPException:
    return HTTPException(401, "Invalid or expired credential", headers={"WWW-Authenticate": "Bearer"})


def create_app(database_url: str | None = None) -> FastAPI:
    url = database_url or os.environ.get("ESP_DATABASE_URL")
    engine = create_engine(url, pool_pre_ping=True, pool_timeout=5, hide_parameters=True) if url else None
    app = FastAPI(title="ESP Management API")
    app.add_middleware(ApiHardening)
    console_origin = os.environ.get("ESP_FRONTEND_ORIGIN")
    if console_origin:
        parsed_origin = urlsplit(console_origin)
        if (
            parsed_origin.scheme != "https"
            or not parsed_origin.hostname
            or parsed_origin.username is not None
            or console_origin != f"https://{parsed_origin.netloc}"
        ):
            raise ValueError("ESP_FRONTEND_ORIGIN must be an exact HTTPS origin")
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[console_origin],
            allow_methods=["GET", "POST", "PUT"],
            allow_headers=["Authorization"],
        )
    bearer = HTTPBearer(auto_error=False)
    viewer_token = os.environ.get("ESP_VIEWER_TOKEN")
    viewer_digest = credential_digest(viewer_token) if viewer_token and len(viewer_token) >= 32 else None
    viewer_org = os.environ.get("ESP_VIEWER_ORGANIZATION_ID")
    viewer_tenant = UUID(viewer_org) if viewer_org else None
    policy_admin = os.environ.get("ESP_POLICY_ADMIN_TOKEN")
    policy_digest = credential_digest(policy_admin) if policy_admin and len(policy_admin) >= 32 else None
    policy_org = os.environ.get("ESP_POLICY_ADMIN_ORGANIZATION_ID")
    policy_tenant = UUID(policy_org) if policy_org else None
    policy_enabled = os.environ.get("ESP_TELEMETRY_POLICY_ENABLED") == "1"
    enrollment_admin = os.environ.get("ESP_ENROLLMENT_ADMIN_TOKEN")
    enrollment_digest = credential_digest(enrollment_admin) if enrollment_admin and len(enrollment_admin) >= 32 else None
    enrollment_group = os.environ.get("ESP_ENROLLMENT_ADMIN_GROUP_ID")
    seed_group = UUID(enrollment_group) if enrollment_group else None
    public_origin = os.environ.get("ESP_PUBLIC_API_ORIGIN")
    if public_origin:
        parsed = urlsplit(public_origin)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or public_origin != f"https://{parsed.netloc}":
            raise ValueError("ESP_PUBLIC_API_ORIGIN must be an exact HTTPS origin")
    enrollment_enabled = (enrollment_digest is not None and enrollment_digest not in (viewer_digest, policy_digest)
                          and viewer_tenant is not None and seed_group is not None and bool(public_origin))

    def database():
        if engine is None:
            raise HTTPException(503, "Database is not configured")
        return engine

    def require_viewer(auth: HTTPAuthorizationCredentials | None) -> UUID:
        if viewer_tenant is None or (viewer_digest is None and not enrollment_enabled):
            raise HTTPException(404, "Endpoint viewer is disabled")
        if auth is None:
            raise unauthorized()
        supplied = credential_digest(auth.credentials)
        is_viewer = viewer_digest is not None and compare_digest(viewer_digest, supplied)
        is_admin = enrollment_enabled and enrollment_digest is not None and compare_digest(enrollment_digest, supplied)
        if not (is_viewer or is_admin):
            raise unauthorized()
        return viewer_tenant

    def require_policy_admin(auth: HTTPAuthorizationCredentials | None) -> UUID:
        if not policy_enabled or policy_digest is None or policy_tenant is None or policy_digest == viewer_digest:
            raise HTTPException(404, "Policy administration is disabled")
        if auth is None or not compare_digest(policy_digest, credential_digest(auth.credentials)):
            raise unauthorized()
        return policy_tenant

    def require_enrollment_admin(auth: HTTPAuthorizationCredentials | None) -> None:
        if not enrollment_enabled or enrollment_digest is None:
            raise HTTPException(404, "Enrollment administration is disabled")
        if auth is None or not compare_digest(enrollment_digest, credential_digest(auth.credentials)):
            raise unauthorized()

    scan_schedule_enabled = os.environ.get("ESP_SCAN_SCHEDULE_ENABLED") == "1"

    @app.get("/api/v1/admin/scan-schedule")
    def read_scan_schedule(response: Response, auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        require_enrollment_admin(auth)
        if not scan_schedule_enabled:
            raise HTTPException(404, "Central scan scheduling is disabled")
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            interval = connection.execute(text(
                "SELECT interval_minutes FROM public.scan_schedules WHERE organization_id = :tenant"
            ), {"tenant": viewer_tenant}).scalar_one_or_none()
        return {"interval_minutes": interval}

    @app.post("/api/v1/admin/scan-schedule")
    def write_scan_schedule(payload: ScanScheduleChange, response: Response,
                            auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        require_enrollment_admin(auth)
        if not scan_schedule_enabled:
            raise HTTPException(404, "Central scan scheduling is disabled")
        with database().begin() as connection:
            connection.execute(text("""
                INSERT INTO public.scan_schedules (organization_id, interval_minutes)
                VALUES (:tenant, :interval)
                ON CONFLICT (organization_id) DO UPDATE SET interval_minutes = EXCLUDED.interval_minutes
            """), {"tenant": viewer_tenant, "interval": payload.interval_minutes})
        response.headers["Cache-Control"] = "no-store"
        return {"interval_minutes": payload.interval_minutes}

    @app.get("/api/v1/admin/session", status_code=204)
    def check_admin_session(auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        require_enrollment_admin(auth)
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/admin/seed-links", status_code=201)
    def create_seed_link(response: Response, auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        require_enrollment_admin(auth)
        seed = token_urlsafe(32)
        lifetime = 15 * 60
        with database().begin() as connection:
            connection.execute(text("""
                INSERT INTO public.enrollment_tokens
                    (organization_id, group_id, token_digest, expires_at, max_uses)
                VALUES (:tenant, :group_id, :digest, now() + (:lifetime * interval '1 second'), 1)
            """), {"tenant": viewer_tenant, "group_id": seed_group,
                    "digest": credential_digest(seed), "lifetime": lifetime})
        response.headers["Cache-Control"] = "no-store"
        return {"link": f"{public_origin}/enroll-device#{seed}", "expires_in_seconds": lifetime}

    @app.exception_handler(SQLAlchemyError)
    async def database_error(_request: Request, _error: SQLAlchemyError):
        return Response(status_code=503)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _error: RequestValidationError):
        # Validation errors may otherwise include raw enrollment inputs.
        return Response(status_code=422)

    @app.get("/health/live")
    def live():
        return {"status": "ok"}

    @app.get("/health/ready")
    def ready():
        with database().connect() as connection:
            installed = connection.execute(text("""
                SELECT
                  to_regprocedure('public.enroll_endpoint(bytea,uuid,text,bytea,timestamptz)') IS NOT NULL
                  AND to_regprocedure('public.record_endpoint_heartbeat(bytea,text)') IS NOT NULL
                  AND to_regclass('public.network_connection_observations') IS NOT NULL
                  AND (NOT :policy_enabled OR to_regclass('public.telemetry_policies') IS NOT NULL)
            """), {"policy_enabled": policy_enabled}).scalar_one()
        if not installed:
            raise HTTPException(503, "Required database migrations are missing")
        return {"status": "ready"}

    @app.get("/api/v1/admin/telemetry-policy")
    def get_telemetry_policy(response: Response, auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        tenant = require_policy_admin(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            policy = connection.execute(text("""
                SELECT revision, network_enabled FROM public.telemetry_policies WHERE organization_id = :tenant
            """), {"tenant": tenant}).mappings().one_or_none()
        return dict(policy) if policy is not None else {"revision": 0, "network_enabled": True}

    @app.put("/api/v1/admin/telemetry-policy")
    def set_telemetry_policy(payload: TelemetryPolicyChange, response: Response,
                             auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        tenant = require_policy_admin(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().begin() as connection:
            updated = connection.execute(text("""
                WITH changed AS (
                    UPDATE public.telemetry_policies
                    SET revision = revision + 1, network_enabled = :enabled, updated_at = clock_timestamp()
                    WHERE organization_id = :tenant AND revision = :expected
                    RETURNING revision, network_enabled
                ), initialized AS (
                    INSERT INTO public.telemetry_policies (organization_id, revision, network_enabled)
                    SELECT :tenant, 1, :enabled WHERE :expected = 0
                    ON CONFLICT (organization_id) DO NOTHING
                    RETURNING revision, network_enabled
                )
                SELECT * FROM changed UNION ALL SELECT * FROM initialized
            """), {"tenant": tenant, "enabled": payload.network_enabled,
                    "expected": payload.expected_revision}).mappings().one_or_none()
            if updated is None:
                raise HTTPException(409, "Policy revision changed; reload before retrying")
        return dict(updated)

    @app.post("/api/v1/agent/enroll", status_code=201)
    def enroll(payload: Enrollment, response: Response) -> EnrolledEndpoint:
        token = payload.token.get_secret_value()
        if not 32 <= len(token) <= 256:
            raise unauthorized()
        credential = token_urlsafe(32)
        deadline = datetime.now(UTC) + timedelta(days=30)
        try:
            with database().begin() as connection:
                endpoint = connection.execute(text("""
                    SELECT organization_id, endpoint_id
                    FROM public.enroll_endpoint(
                        :token, :installation, :hostname, :credential, :expires_at
                    )
                """), {
                    "token": credential_digest(token),
                    "installation": payload.installation_id,
                    "hostname": payload.hostname,
                    "credential": credential_digest(credential),
                    "expires_at": deadline,
                }).one_or_none()
                if endpoint is None:
                    raise unauthorized()
        except IntegrityError as error:
            if getattr(error.orig, "diag", None) is not None and error.orig.diag.constraint_name == (
                "endpoints_organization_id_installation_id_key"
            ):
                raise HTTPException(409, "Installation already enrolled") from None
            raise
        response.headers["Cache-Control"] = "no-store"
        return EnrolledEndpoint(
            organization_id=endpoint.organization_id,
            endpoint_id=endpoint.endpoint_id,
            credential=credential,
            expires_at=deadline,
        )

    @app.post("/api/v1/agent/heartbeat", status_code=204)
    def heartbeat(
        payload: Heartbeat,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Response:
        if auth is None or not 32 <= len(auth.credentials) <= 256:
            raise unauthorized()
        digest = credential_digest(auth.credentials)
        with database().begin() as connection:
            accepted = connection.execute(text("""
                SELECT public.record_endpoint_heartbeat(:credential, :version)
            """), {
                "credential": digest,
                "version": payload.agent_version,
            }).scalar_one()
            if not accepted:
                raise unauthorized()
            for event_type, summary in (
                ("windows_event_log_summary", payload.event_log_summary),
                ("windows_machine_health", payload.machine_health),
                ("windows_machine_audit", payload.machine_audit),
                ("endpoint_file_scan", payload.file_scan),
                ("windows_protection_status", payload.protection),
                ("windows_usb_activity", payload.usb_activity),
                ("windows_event_timeline", payload.event_timeline),
            ):
                if summary is None:
                    continue
                # The heartbeat function has already authenticated and locked this
                # credential and endpoint for the duration of this transaction.
                connection.execute(text("""
                    INSERT INTO public.endpoint_events AS previous (
                        organization_id, endpoint_id, event_id, event_type, occurred_at, payload
                    )
                    SELECT organization_id, endpoint_id,
                           CASE WHEN :kind = 'windows_event_log_summary' THEN endpoint_id
                                WHEN :kind = 'windows_machine_audit' THEN '00000000-0000-0000-0000-000000000002'::uuid
                                WHEN :kind = 'endpoint_file_scan' THEN '00000000-0000-0000-0000-000000000003'::uuid
                                WHEN :kind = 'windows_protection_status' THEN '00000000-0000-0000-0000-000000000004'::uuid
                                WHEN :kind = 'windows_usb_activity' THEN '00000000-0000-0000-0000-000000000005'::uuid
                                WHEN :kind = 'windows_event_timeline' THEN '00000000-0000-0000-0000-000000000006'::uuid
                                ELSE '00000000-0000-0000-0000-000000000001'::uuid END,
                           :kind, clock_timestamp(), CAST(:summary AS jsonb)
                    FROM public.endpoint_credentials WHERE credential_digest = :credential
                    ON CONFLICT (organization_id, endpoint_id, event_id) DO UPDATE
                    SET occurred_at = EXCLUDED.occurred_at, received_at = EXCLUDED.received_at,
                        payload = EXCLUDED.payload
                    WHERE previous.event_type = EXCLUDED.event_type
                """), {"summary": (json.dumps({"sources": [source.model_dump() for source in summary]})
                                    if isinstance(summary, list) else summary.model_dump_json()),
                        "credential": digest, "kind": event_type})
            headers = {}
            if scan_schedule_enabled:
                interval = connection.execute(text("""
                    SELECT s.interval_minutes
                    FROM public.endpoint_credentials c
                    JOIN public.scan_schedules s USING (organization_id)
                    WHERE c.credential_digest = :credential
                """), {"credential": digest}).scalar_one_or_none()
                if interval is not None:
                    headers["X-ESP-Scan-Interval-Minutes"] = str(interval)
            if policy_enabled:
                network_enabled = connection.execute(text("""
                    SELECT COALESCE(p.network_enabled, true)
                    FROM public.endpoint_credentials c
                    LEFT JOIN public.telemetry_policies p USING (organization_id)
                    WHERE c.credential_digest = :credential
                """), {"credential": digest}).scalar_one()
                headers["X-ESP-Network-Telemetry"] = "enabled" if network_enabled else "paused"
        return Response(status_code=204, headers=headers)

    @app.post("/api/v1/agent/network-observations", status_code=201, responses={204: {"description": "Already stored"}})
    def network_observation(
        payload: NetworkObservation,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Response:
        if auth is None or not 32 <= len(auth.credentials) <= 256:
            raise unauthorized()
        with database().begin() as connection:
            result = store_observation(connection, credential_digest(auth.credentials), payload, policy_enabled=policy_enabled)
        if result == "unauthorized":
            raise unauthorized()
        if result == "paused":
            raise HTTPException(403, "Network telemetry is paused by policy")
        if result == "conflict":
            raise HTTPException(409, "Observation ID already used with different data")
        return Response(status_code=201 if result == "created" else 204)

    @app.post("/api/v1/agent/network-observations/batch")
    def network_batch(
        payload: Annotated[list[NetworkObservation], Field(min_length=1, max_length=32)],
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ):
        if auth is None or not 32 <= len(auth.credentials) <= 256:
            raise unauthorized()
        if len({item.observation_id for item in payload}) != len(payload):
            raise HTTPException(422, "Observation IDs must be unique within a batch")
        digest = credential_digest(auth.credentials)
        accepted: list[UUID] = []
        conflicts: list[UUID] = []
        with database().begin() as connection:
            for item in payload:
                result = store_observation(connection, digest, item, policy_enabled=policy_enabled)
                if result == "unauthorized":
                    raise unauthorized()
                if result == "paused":
                    raise HTTPException(403, "Network telemetry is paused by policy")
                (conflicts if result == "conflict" else accepted).append(item.observation_id)
        return {"accepted": accepted, "conflicts": conflicts}

    @app.get("/api/v1/fleet/overview")
    def fleet_overview(
        response: Response,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            return dict(connection.execute(text("""
                SELECT count(*) AS enrolled,
                    count(*) FILTER (WHERE e.revoked_at IS NULL
                        AND h.received_at >= now() - interval '3 minutes') AS online,
                    count(*) FILTER (WHERE e.revoked_at IS NULL
                        AND h.received_at < now() - interval '3 minutes') AS offline,
                    count(*) FILTER (WHERE e.revoked_at IS NULL AND h.received_at IS NULL) AS never_seen,
                    count(*) FILTER (WHERE e.revoked_at IS NOT NULL) AS revoked
                FROM public.endpoints e
                LEFT JOIN public.endpoint_heartbeats h
                  ON h.organization_id = e.organization_id AND h.endpoint_id = e.id
                WHERE e.organization_id = :tenant
            """), {"tenant": tenant}).mappings().one())

    @app.get("/api/v1/endpoints", response_model=list[EndpointSummary])
    def endpoints(
        response: Response,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
        status: Literal["online", "offline", "never seen", "revoked"] | None = None,
        q: Annotated[str, Query(max_length=253)] = "",
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
        offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    ):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            return [dict(row) for row in connection.execute(text("""
                SELECT e.id AS endpoint_id, e.hostname, h.agent_version, h.received_at AS last_seen,
                    logs.payload AS event_log_summary, logs.received_at AS event_log_reported_at,
                    health.payload AS machine_health, health.received_at AS machine_health_reported_at,
                    scans.payload AS file_scan,
                    protection.payload AS protection, protection.received_at AS protection_reported_at,
                    availability.status
                FROM endpoints e LEFT JOIN endpoint_heartbeats h
                  ON h.organization_id = e.organization_id AND h.endpoint_id = e.id
                LEFT JOIN public.endpoint_events logs
                  ON (logs.organization_id, logs.endpoint_id, logs.event_id) = (e.organization_id, e.id, e.id)
                 AND logs.event_type = 'windows_event_log_summary'
                LEFT JOIN public.endpoint_events health
                  ON (health.organization_id, health.endpoint_id) = (e.organization_id, e.id)
                 AND health.event_id = '00000000-0000-0000-0000-000000000001'::uuid
                 AND health.event_type = 'windows_machine_health'
                LEFT JOIN public.endpoint_events scans
                  ON (scans.organization_id, scans.endpoint_id) = (e.organization_id, e.id)
                 AND scans.event_id = '00000000-0000-0000-0000-000000000003'::uuid
                 AND scans.event_type = 'endpoint_file_scan'
                LEFT JOIN public.endpoint_events protection
                  ON (protection.organization_id, protection.endpoint_id) = (e.organization_id, e.id)
                 AND protection.event_id = '00000000-0000-0000-0000-000000000004'::uuid
                 AND protection.event_type = 'windows_protection_status'
                CROSS JOIN LATERAL (
                    SELECT CASE WHEN e.revoked_at IS NOT NULL THEN 'revoked'
                                WHEN h.received_at IS NULL THEN 'never seen'
                                WHEN h.received_at >= now() - interval '3 minutes' THEN 'online'
                                ELSE 'offline' END AS status
                ) availability
                WHERE e.organization_id = :tenant
                  AND (:status = '' OR availability.status = :status)
                  AND (:search = '' OR strpos(lower(e.hostname), :search) > 0
                                      OR strpos(e.id::text, :search) > 0)
                ORDER BY e.enrolled_at DESC, e.id
                LIMIT :limit OFFSET :offset
            """), {"tenant": tenant, "status": status or "", "search": q.strip().lower(), "limit": limit, "offset": offset}).mappings()]

    @app.get("/api/v1/endpoints/{endpoint_id}/audit", response_model=MachineAuditSnapshot | None)
    def endpoint_audit(
        endpoint_id: UUID,
        response: Response,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            entry = connection.execute(text("""
                SELECT payload AS audit, received_at AS reported_at
                FROM public.endpoint_events
                WHERE organization_id = :tenant AND endpoint_id = :endpoint
                  AND event_id = '00000000-0000-0000-0000-000000000002'::uuid
                  AND event_type = 'windows_machine_audit'
            """), {"tenant": tenant, "endpoint": endpoint_id}).mappings().one_or_none()
        return dict(entry) if entry else None

    @app.get("/api/v1/endpoints/{endpoint_id}/usb-activity")
    def endpoint_usb_activity(endpoint_id: UUID, response: Response,
                              auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            row = connection.execute(text("""
                SELECT payload AS activity, received_at AS reported_at
                FROM public.endpoint_events
                WHERE organization_id = :tenant AND endpoint_id = :endpoint
                  AND event_id = '00000000-0000-0000-0000-000000000005'::uuid
                  AND event_type = 'windows_usb_activity'
            """), {"tenant": tenant, "endpoint": endpoint_id}).mappings().one_or_none()
        return dict(row) if row is not None else None

    @app.get("/api/v1/endpoints/{endpoint_id}/event-timeline")
    def endpoint_event_timeline(endpoint_id: UUID, response: Response,
                                auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            row = connection.execute(text("""
                SELECT payload->'sources' AS sources, received_at AS reported_at
                FROM public.endpoint_events
                WHERE organization_id = :tenant AND endpoint_id = :endpoint
                  AND event_id = '00000000-0000-0000-0000-000000000006'::uuid
                  AND event_type = 'windows_event_timeline'
            """), {"tenant": tenant, "endpoint": endpoint_id}).mappings().one_or_none()
        return dict(row) if row is not None else None

    @app.get("/api/v1/endpoints/{endpoint_id}/network-findings")
    def endpoint_network_findings(
        endpoint_id: UUID,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ):
        tenant = require_viewer(auth)
        with database().connect() as connection:
            return network_findings(connection, tenant, endpoint_id)

    @app.get("/api/v1/network-observations")
    def list_network_observations(
        response: Response,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
        endpoint_id: UUID | None = None,
        tcp_port: Annotated[int | None, Query(ge=1, le=65535)] = None,
        limit: Annotated[int, Query(ge=1, le=100)] = 100,
        offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
    ):
        tenant = require_viewer(auth)
        response.headers["Cache-Control"] = "no-store"
        with database().connect() as connection:
            return [dict(row) for row in connection.execute(text("""
                SELECT n.endpoint_id, n.observation_id, e.hostname, n.observed_at, n.received_at,
                    n.observation_source, n.transport, host(n.local_address) AS local_address,
                    n.local_port, host(n.remote_address) AS remote_address, n.remote_port, n.process_id, n.process_started_at
                FROM public.network_connection_observations n
                JOIN public.endpoints e ON (e.organization_id, e.id) = (n.organization_id, n.endpoint_id)
                WHERE n.organization_id = :tenant
                  AND (CAST(:endpoint_id AS uuid) IS NULL OR n.endpoint_id = :endpoint_id)
                  AND (CAST(:tcp_port AS integer) IS NULL
                       OR (n.transport = 'tcp' AND (n.local_port = :tcp_port OR n.remote_port = :tcp_port)))
                ORDER BY n.observed_at DESC, n.endpoint_id, n.observation_id
                LIMIT :limit OFFSET :offset
            """), {
                "tenant": tenant, "endpoint_id": endpoint_id, "tcp_port": tcp_port,
                "limit": limit, "offset": offset,
            }).mappings()]

    console_dir = os.environ.get("ESP_CONSOLE_DIR")
    if console_dir:
        app.mount("/", StaticFiles(directory=console_dir, html=True), name="console")

    return app
