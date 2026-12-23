import os
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import compare_digest, token_urlsafe
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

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


class Heartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_version: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
    event_log_summary: EventLogSummary | None = None
    machine_health: MachineHealth | None = None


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


def credential_digest(value: str) -> bytes:
    return sha256(value.encode("utf-8")).digest()


def unauthorized() -> HTTPException:
    return HTTPException(401, "Invalid or expired credential", headers={"WWW-Authenticate": "Bearer"})


def create_app(database_url: str | None = None) -> FastAPI:
    url = database_url or os.environ.get("ESP_DATABASE_URL")
    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True) if url else None
    app = FastAPI(title="ESP Management API")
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
            allow_methods=["GET"],
            allow_headers=["Authorization"],
        )
    bearer = HTTPBearer(auto_error=False)
    viewer_token = os.environ.get("ESP_VIEWER_TOKEN")
    viewer_digest = credential_digest(viewer_token) if viewer_token and len(viewer_token) >= 32 else None
    viewer_org = os.environ.get("ESP_VIEWER_ORGANIZATION_ID")
    viewer_tenant = UUID(viewer_org) if viewer_org else None

    def database():
        if engine is None:
            raise HTTPException(503, "Database is not configured")
        return engine

    def require_viewer(auth: HTTPAuthorizationCredentials | None) -> UUID:
        if viewer_digest is None or viewer_tenant is None:
            raise HTTPException(404, "Endpoint viewer is disabled")
        if auth is None or not compare_digest(viewer_digest, credential_digest(auth.credentials)):
            raise unauthorized()
        return viewer_tenant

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
            """)).scalar_one()
        if not installed:
            raise HTTPException(503, "Required database migrations are missing")
        return {"status": "ready"}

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
                                ELSE '00000000-0000-0000-0000-000000000001'::uuid END,
                           :kind, clock_timestamp(), CAST(:summary AS jsonb)
                    FROM public.endpoint_credentials WHERE credential_digest = :credential
                    ON CONFLICT (organization_id, endpoint_id, event_id) DO UPDATE
                    SET occurred_at = EXCLUDED.occurred_at, received_at = EXCLUDED.received_at,
                        payload = EXCLUDED.payload
                    WHERE previous.event_type = EXCLUDED.event_type
                """), {"summary": summary.model_dump_json(), "credential": digest, "kind": event_type})
        return Response(status_code=204)

    @app.post("/api/v1/agent/network-observations", status_code=201, responses={204: {"description": "Already stored"}})
    def network_observation(
        payload: NetworkObservation,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Response:
        if auth is None or not 32 <= len(auth.credentials) <= 256:
            raise unauthorized()
        with database().begin() as connection:
            result = store_observation(connection, credential_digest(auth.credentials), payload)
        if result == "unauthorized":
            raise unauthorized()
        if result == "conflict":
            raise HTTPException(409, "Observation ID already used with different data")
        return Response(status_code=201 if result == "created" else 204)

    @app.get("/api/v1/endpoints", response_model=list[EndpointSummary])
    def endpoints(
        response: Response,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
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
                    CASE WHEN e.revoked_at IS NOT NULL THEN 'revoked'
                         WHEN h.received_at IS NULL THEN 'never seen'
                         WHEN h.received_at >= now() - interval '3 minutes' THEN 'online'
                         ELSE 'offline' END AS status
                FROM endpoints e LEFT JOIN endpoint_heartbeats h
                  ON h.organization_id = e.organization_id AND h.endpoint_id = e.id
                LEFT JOIN public.endpoint_events logs
                  ON (logs.organization_id, logs.endpoint_id, logs.event_id) = (e.organization_id, e.id, e.id)
                 AND logs.event_type = 'windows_event_log_summary'
                LEFT JOIN public.endpoint_events health
                  ON (health.organization_id, health.endpoint_id) = (e.organization_id, e.id)
                 AND health.event_id = '00000000-0000-0000-0000-000000000001'::uuid
                 AND health.event_type = 'windows_machine_health'
                WHERE e.organization_id = :tenant
                  AND (:search = '' OR strpos(lower(e.hostname), :search) > 0
                                      OR strpos(e.id::text, :search) > 0)
                ORDER BY e.enrolled_at DESC, e.id
                LIMIT :limit OFFSET :offset
            """), {"tenant": tenant, "search": q.strip().lower(), "limit": limit, "offset": offset}).mappings()]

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
                SELECT n.endpoint_id, n.observation_id, e.hostname, n.observed_at,
                    n.observation_source, n.transport, host(n.local_address) AS local_address,
                    n.local_port, host(n.remote_address) AS remote_address, n.remote_port, n.process_id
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
