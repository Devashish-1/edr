from ipaddress import IPv6Address
from typing import Annotated, Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator
from sqlalchemy import Connection, text

Port = Annotated[int, Field(strict=True, ge=0, le=65535)]


class NetworkObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    observation_id: UUID
    observed_at: AwareDatetime
    observation_source: Literal["socket_snapshot", "os_connection_event"]
    transport: Literal["tcp", "udp"]
    local_address: IPvAnyAddress
    local_port: Port
    remote_address: IPvAnyAddress | None = None
    remote_port: Port | None = None
    process_id: Annotated[int, Field(strict=True, ge=0, le=4294967295)] | None = None
    process_started_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def validate_connection(self) -> Self:
        if (self.remote_address is None) != (self.remote_port is None):
            raise ValueError("remote address and port must be provided together")
        if self.remote_address and self.remote_address.version != self.local_address.version:
            raise ValueError("local and remote address families must match")
        if any(
            isinstance(address, IPv6Address) and address.scope_id is not None
            for address in (self.local_address, self.remote_address)
        ):
            raise ValueError("address scope identifiers are not supported")
        if self.process_started_at is not None and (
            self.process_id is None or self.process_started_at > self.observed_at
        ):
            raise ValueError("process start requires a PID and must not follow the observation")
        return self


def store_observation(
    db: Connection, digest: bytes, observation: NetworkObservation, *, policy_enabled: bool
) -> Literal["created", "duplicate", "conflict", "unauthorized", "paused"]:
    identity = db.execute(text("""
        SELECT c.organization_id, c.endpoint_id
        FROM public.endpoint_credentials c
        JOIN public.endpoints e ON (e.organization_id, e.id) = (c.organization_id, c.endpoint_id)
        WHERE c.credential_digest = :digest AND c.revoked_at IS NULL
          AND e.revoked_at IS NULL AND c.expires_at > clock_timestamp()
        FOR SHARE OF c, e
    """), {"digest": digest}).one_or_none()
    if identity is None:
        return "unauthorized"
    if policy_enabled and db.execute(text("""
        SELECT network_enabled FROM public.telemetry_policies WHERE organization_id = :organization
    """), {"organization": identity.organization_id}).scalar_one_or_none() is False:
        return "paused"

    values = observation.model_dump()
    values.update(organization=identity.organization_id, endpoint=identity.endpoint_id)
    values["local_address"] = str(observation.local_address)
    values["remote_address"] = str(observation.remote_address) if observation.remote_address else None
    inserted = db.execute(text("""
        INSERT INTO public.network_connection_observations (
            organization_id, endpoint_id, observation_id, observed_at, observation_source,
            transport, local_address, local_port, remote_address, remote_port, process_id,
            process_started_at
        ) VALUES (
            :organization, :endpoint, :observation_id, :observed_at, :observation_source,
            :transport, CAST(:local_address AS inet), :local_port, CAST(:remote_address AS inet),
            :remote_port, :process_id, :process_started_at
        )
        ON CONFLICT (organization_id, endpoint_id, observation_id) DO NOTHING
        RETURNING observation_id
    """), values).scalar_one_or_none()
    if inserted is not None:
        return "created"
    same = db.execute(text("""
        SELECT ROW(observed_at, observation_source, transport, local_address, local_port,
                   remote_address, remote_port, process_id, process_started_at)
          IS NOT DISTINCT FROM
               ROW(CAST(:observed_at AS timestamptz), CAST(:observation_source AS text),
                   CAST(:transport AS text), CAST(:local_address AS inet), CAST(:local_port AS integer),
                   CAST(:remote_address AS inet), CAST(:remote_port AS integer),
                   CAST(:process_id AS bigint), CAST(:process_started_at AS timestamptz))
        FROM public.network_connection_observations
        WHERE organization_id = :organization AND endpoint_id = :endpoint
          AND observation_id = :observation_id
    """), values).scalar_one_or_none()
    return "duplicate" if same else "conflict"
