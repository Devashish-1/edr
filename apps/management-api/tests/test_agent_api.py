import os
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from app.hardening import MAX_REQUEST_BYTES
from app.main import create_app


def scan_report():
    return {
        "completed_at": int(datetime.now(UTC).timestamp()),
        "targets": 3,
        "scanned": 2,
        "failed": 1,
        "yara_hits": 1,
        "heuristic_hits": 1,
        "yara_sources_loaded": 2,
        "yara_sources_with_errors": 1,
        "configuration_error": False,
        "selection_limited": False,
    }


def test_api_request_limits_and_response_headers(monkeypatch):
    monkeypatch.delenv("ESP_DATABASE_URL", raising=False)
    monkeypatch.setenv("ESP_FRONTEND_ORIGIN", "https://esp-test.vercel.app")
    with TestClient(create_app()) as client:
        route = "/api/v1/agent/heartbeat"
        headers = {"Content-Type": "application/json", "Origin": "https://esp-test.vercel.app"}
        body = b'{"agent_version":"1"}'

        for content in (b" " * (MAX_REQUEST_BYTES + 1), iter((b" " * MAX_REQUEST_BYTES, b" "))):
            rejected = client.post(route, content=content, headers=headers)
            assert rejected.status_code == 413
            assert rejected.headers["cache-control"] == "no-store"
            assert rejected.headers["access-control-allow-origin"] == headers["Origin"]

        accepted_size = client.post(route, content=body.ljust(MAX_REQUEST_BYTES), headers=headers)
        assert accepted_size.status_code == 401
        assert accepted_size.headers["cache-control"] == "no-store"
        assert accepted_size.headers["x-content-type-options"] == "nosniff"
        assert accepted_size.headers["x-frame-options"] == "DENY"
        assert accepted_size.headers["referrer-policy"] == "no-referrer"


def test_invalid_scan_summary_is_rejected(monkeypatch):
    monkeypatch.delenv("ESP_DATABASE_URL", raising=False)
    with TestClient(create_app()) as client:
        for invalid in ({"failed": 2}, {"yara_hits": 3}, {"file_path": "not accepted"}):
            response = client.post("/api/v1/agent/heartbeat", json={
                "agent_version": "1", "file_scan": {**scan_report(), **invalid},
            })
            assert response.status_code == 422
        assert client.post("/api/v1/agent/heartbeat", json={
            "agent_version": "1",
            "protection": {"antivirus": "definitely_secure", "firewall": "healthy"},
        }).status_code == 422


def test_health_without_database(monkeypatch):
    monkeypatch.delenv("ESP_DATABASE_URL", raising=False)
    with TestClient(create_app()) as client:
        assert client.get("/health/live").status_code == 200
        assert client.get("/health/ready").status_code == 503
        assert client.post("/api/v1/agent/heartbeat", json={"agent_version": "1"}).status_code == 401


def test_cross_origin_viewer_preflight(monkeypatch):
    origin = "https://esp-test.vercel.app"
    monkeypatch.setenv("ESP_FRONTEND_ORIGIN", origin)
    with TestClient(create_app()) as client:
        headers = {
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        }
        accepted = client.options("/api/v1/endpoints", headers=headers)
        assert accepted.status_code == 200
        assert accepted.headers["access-control-allow-origin"] == origin
        policy = client.options("/api/v1/admin/telemetry-policy", headers={
            **headers, "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization,content-type",
        })
        assert policy.status_code == 200
        rejected = client.options("/api/v1/endpoints", headers={**headers, "Origin": "https://other.example"})
        assert rejected.status_code == 400
        assert "access-control-allow-origin" not in rejected.headers


def test_enrollment_admin_session_is_distinct_from_viewer(monkeypatch):
    viewer, admin = token_urlsafe(32), token_urlsafe(32)
    monkeypatch.setenv("ESP_VIEWER_TOKEN", viewer)
    monkeypatch.setenv("ESP_VIEWER_ORGANIZATION_ID", str(uuid4()))
    monkeypatch.setenv("ESP_ENROLLMENT_ADMIN_TOKEN", admin)
    monkeypatch.setenv("ESP_ENROLLMENT_ADMIN_GROUP_ID", str(uuid4()))
    monkeypatch.setenv("ESP_PUBLIC_API_ORIGIN", "https://esp-api.example")
    monkeypatch.delenv("ESP_DATABASE_URL", raising=False)
    with TestClient(create_app()) as client:
        endpoint = "/api/v1/admin/session"
        assert client.get(endpoint).status_code == 401
        assert client.get(endpoint, headers={"Authorization": "Bearer " + viewer}).status_code == 401
        headers = {"Authorization": "Bearer " + admin}
        session = client.get(endpoint, headers=headers)
        assert session.status_code == 204
        assert session.headers["cache-control"] == "no-store"
        assert client.get("/api/v1/endpoints", headers=headers).status_code == 503


def test_enrollment_heartbeat_and_revocation(monkeypatch):
    url = os.environ.get("ESP_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set ESP_TEST_DATABASE_URL to a disposable migrated database")
    tenant, group, installation = uuid4(), uuid4(), uuid4()
    viewer = token_urlsafe(32)
    monkeypatch.setenv("ESP_VIEWER_TOKEN", viewer)
    monkeypatch.setenv("ESP_VIEWER_ORGANIZATION_ID", str(tenant))
    enrollment_admin = token_urlsafe(32)
    monkeypatch.setenv("ESP_ENROLLMENT_ADMIN_TOKEN", enrollment_admin)
    monkeypatch.setenv("ESP_ENROLLMENT_ADMIN_GROUP_ID", str(group))
    monkeypatch.setenv("ESP_PUBLIC_API_ORIGIN", "https://esp-api.example")
    admin = token_urlsafe(32)
    monkeypatch.setenv("ESP_POLICY_ADMIN_TOKEN", admin)
    monkeypatch.setenv("ESP_TELEMETRY_POLICY_ENABLED", "1")
    monkeypatch.setenv("ESP_SCAN_SCHEDULE_ENABLED", "1")
    monkeypatch.setenv("ESP_POLICY_ADMIN_ORGANIZATION_ID", str(tenant))
    engine = create_engine(url, hide_parameters=True)
    with engine.begin() as db:
        db.execute(text("INSERT INTO organizations (id, name) VALUES (:tenant, 'API test')"), {"tenant": tenant})
        db.execute(text("""
            INSERT INTO endpoint_groups (organization_id, id, name) VALUES (:tenant, :group, 'Test')
        """), {"tenant": tenant, "group": group})
    engine.dispose()
    with TestClient(create_app(url)) as client:
        assert client.get("/health/ready").status_code == 200
        seeds = "/api/v1/admin/seed-links"
        assert client.post(seeds, headers={"Authorization": "Bearer " + viewer}).status_code == 401
        assert client.post(seeds, headers={"Authorization": "Bearer " + admin}).status_code == 401
        issued = client.post(seeds, headers={"Authorization": "Bearer " + enrollment_admin})
        assert issued.status_code == 201
        assert client.get("/api/v1/endpoints", headers={"Authorization": "Bearer " + enrollment_admin}).status_code == 200
        assert issued.headers["cache-control"] == "no-store"
        assert issued.json()["expires_in_seconds"] == 900
        prefix, token = issued.json()["link"].split("#")
        assert prefix == "https://esp-api.example/enroll-device"
        payload = {"installation_id": str(installation), "hostname": "test-host", "token": token}
        enrolled = client.post("/api/v1/agent/enroll", json=payload)
        assert enrolled.status_code == 201, enrolled.text
        assert enrolled.headers["cache-control"] == "no-store"
        assert enrolled.json()["organization_id"] == str(tenant)
        assert client.post("/api/v1/agent/enroll", json=payload).status_code == 401
        auth = {"Authorization": "Bearer " + enrolled.json()["credential"]}
        schedule_route = "/api/v1/admin/scan-schedule"
        scheduler = {"Authorization": "Bearer " + enrollment_admin}
        assert client.get(schedule_route, headers=scheduler).json() == {"interval_minutes": None}
        assert client.post(schedule_route, json={"interval_minutes": 60}, headers=auth).status_code == 401
        assert client.post(schedule_route, json={"interval_minutes": 1}, headers=scheduler).status_code == 422
        assert client.post(schedule_route, json={"interval_minutes": 60}, headers=scheduler).status_code == 200
        response = client.post("/api/v1/agent/heartbeat", json={"agent_version": "1"}, headers=auth)
        assert response.headers["x-esp-scan-interval-minutes"] == "60"
        machine_audit = {
            "software": [{"name": "Test package", "version": "1"}],
            "software_truncated": False,
            "software_changes": [{
                "action": "installed", "software": {"name": "Test package", "version": "1"},
                "observed_at": int(datetime.now(UTC).timestamp()),
            }],
            "canary": {"state": "changed"},
            "process_activity": {"source": "process_lifecycle", "state": "available", "count": 2,
                                 "recent": [{"event_id": 4688, "occurred_at": 1700000000},
                                            {"event_id": 4689, "occurred_at": 1700000001}]},
            "protected_folder_activity": {"source": "controlled_folder_access", "state": "available", "count": 1,
                                          "recent": [{"event_id": 1123, "occurred_at": 1700000000}]},
            "network_interfaces": {
                "interfaces": [
                    {"index": 3, "alias": "Test interface", "status": "up", "mtu": 1500,
                     "received_bytes": "18446744073709551615", "sent_bytes": "42"},
                ],
                "truncated": False,
            },
            "process_inventory": {
                "processes": [
                    {"pid": 10, "name": "parent.exe", "started_at": "2026-01-01T00:00:00Z", "parent_pid": None},
                    {"pid": 20, "name": "child.exe", "started_at": "2026-01-01T00:00:01Z", "parent_pid": 10},
                ],
                "truncated": False,
            },
            "keyboard_devices": 0,
            "usb_device_nodes": 2,
            "sources": [
                {"source": "kernel", "state": "available", "count": 1,
                 "recent": [{"event_id": 41, "occurred_at": int(datetime.now(UTC).timestamp())}]},
                {"source": "file_shares", "state": "access_denied", "count": None, "recent": []},
            ],
        }
        file_scan = scan_report()
        protection = {"antivirus": "healthy", "firewall": "not_monitored"}
        heartbeat = {
            "agent_version": "1", "machine_audit": machine_audit,
            "file_scan": file_scan, "protection": protection,
        }
        assert client.post("/api/v1/agent/heartbeat", json=heartbeat, headers=auth).status_code == 204
        assert client.post("/api/v1/agent/heartbeat", json={"agent_version": "1"}, headers=auth).status_code == 204
        bad_source = {"source": "file_shares", "state": "access_denied", "count": 0, "recent": []}
        assert client.post("/api/v1/agent/heartbeat", json={
            **heartbeat, "machine_audit": {**machine_audit, "sources": [bad_source]},
        }, headers=auth).status_code == 422
        assert client.get("/api/v1/endpoints", headers=auth).status_code == 401
        viewer_headers = {"Authorization": "Bearer " + viewer}
        overview = "/api/v1/fleet/overview"
        assert client.get(overview, headers=auth).status_code == 401
        assert client.get(overview, headers=viewer_headers).json() == {
            "enrolled": 1, "online": 1, "offline": 0, "never_seen": 0, "revoked": 0,
        }
        visible = client.get("/api/v1/endpoints", headers=viewer_headers)
        assert visible.status_code == 200
        assert [(row["hostname"], row["status"]) for row in visible.json()] == [("test-host", "online")]
        assert visible.json()[0]["file_scan"] == file_scan
        assert visible.json()[0]["protection"] == protection
        assert visible.json()[0]["protection_reported_at"]
        device = enrolled.json()["endpoint_id"]
        timeline_route = f"/api/v1/endpoints/{device}/event-timeline"
        sources = [{"source": "kernel", "state": "available", "count": 1,
                    "recent": [{"event_id": 41, "occurred_at": 1700000000}]}]
        assert client.get(timeline_route, headers=viewer_headers).json() is None
        assert client.post("/api/v1/agent/heartbeat", json={"agent_version": "0.2.8", "event_timeline": sources}, headers=auth).status_code == 204
        assert client.get(timeline_route, headers=auth).status_code == 401
        assert client.get(timeline_route, headers=viewer_headers).json()["sources"] == sources
        assert client.get(f"/api/v1/endpoints/{uuid4()}/event-timeline", headers=viewer_headers).json() is None
        usb_route = f"/api/v1/endpoints/{device}/usb-activity"
        usb = {"recent": [{"observed_at": 1700000000, "connected": 2, "disconnected": 0}]}
        assert client.get(usb_route, headers=viewer_headers).json() is None
        assert client.post("/api/v1/agent/heartbeat", json={"agent_version": "0.2.6", "usb_activity": usb}, headers=auth).status_code == 204
        assert client.get(usb_route, headers=auth).status_code == 401
        assert client.get(usb_route, headers=viewer_headers).json()["activity"] == usb
        assert client.get(f"/api/v1/endpoints/{uuid4()}/usb-activity", headers=viewer_headers).json() is None
        audit_route = f"/api/v1/endpoints/{device}/audit"
        assert client.get(audit_route, headers=auth).status_code == 401
        snapshot = client.get(audit_route, headers=viewer_headers)
        assert snapshot.status_code == 200
        assert snapshot.json()["audit"] == machine_audit
        counters = machine_audit["network_interfaces"]
        invalid_counters = {
            **counters,
            "interfaces": [{**counters["interfaces"][0], "received_bytes": "18446744073709551616"}],
        }
        assert client.post("/api/v1/agent/heartbeat", headers=auth, json={
            **heartbeat, "machine_audit": {**machine_audit, "network_interfaces": invalid_counters},
        }).status_code == 422
        inventory = machine_audit["process_inventory"]
        invalid_inventory = {
            **inventory,
            "processes": [{**inventory["processes"][0], "parent_pid": 20}, inventory["processes"][1]],
        }
        assert client.post("/api/v1/agent/heartbeat", headers=auth, json={
            **heartbeat, "machine_audit": {**machine_audit, "process_inventory": invalid_inventory},
        }).status_code == 422
        assert client.get(f"/api/v1/endpoints/{uuid4()}/audit", headers=viewer_headers).json() is None
        assert len(client.get("/api/v1/endpoints?q=TEST-HOST&limit=1", headers=viewer_headers).json()) == 1
        assert client.get("/api/v1/endpoints?q=missing", headers=viewer_headers).json() == []
        filtered = client.get("/api/v1/endpoints", params={"status": "online", "q": "TEST-HOST"}, headers=viewer_headers)
        assert filtered.status_code == 200
        assert [row["endpoint_id"] for row in filtered.json()] == [str(device)]
        assert client.get("/api/v1/endpoints?status=offline", headers=viewer_headers).json() == []
        assert client.get("/api/v1/endpoints?status=unknown", headers=viewer_headers).status_code == 422
        assert client.get("/api/v1/endpoints?offset=1", headers=viewer_headers).json() == []
        assert client.get("/api/v1/endpoints?limit=101", headers=viewer_headers).status_code == 422
        network_url = "/api/v1/agent/network-observations"
        observation = {
            "observation_id": str(uuid4()),
            "observed_at": int(datetime.now(UTC).timestamp()),
            "observation_source": "socket_snapshot",
            "transport": "tcp",
            "local_address": "2001:db8::1",
            "local_port": 443,
        }
        assert client.post(network_url, json=observation).status_code == 401
        assert client.post(network_url, json={**observation, "remote_port": 443}, headers=auth).status_code == 422
        assert client.post(network_url, json={**observation, "organization_id": str(tenant)}, headers=auth).status_code == 422
        assert client.post(network_url, json=observation, headers=auth).status_code == 201
        assert client.post(network_url, json=observation, headers=auth).status_code == 204
        assert client.post(network_url, json={**observation, "local_port": 444}, headers=auth).status_code == 409
        batch_url = network_url + "/batch"
        second = {**observation, "observation_id": str(uuid4())}
        policy = "/api/v1/admin/telemetry-policy"
        admin_headers = {"Authorization": "Bearer " + admin}
        pause = {"expected_revision": 0, "network_enabled": False}
        assert client.put(policy, json=pause, headers=viewer_headers).status_code == 401
        assert client.put(policy, json=pause, headers=auth).status_code == 401
        assert client.get(policy, headers=admin_headers).json() == {"revision": 0, "network_enabled": True}
        assert client.put(policy, json=pause, headers=admin_headers).json() == {"revision": 1, "network_enabled": False}
        assert client.put(policy, json=pause, headers=admin_headers).status_code == 409
        assert client.post(network_url, json=second, headers=auth).status_code == 403
        assert client.post(batch_url, json=[second], headers=auth).status_code == 403
        assert client.post("/api/v1/agent/heartbeat", json=heartbeat, headers=auth).headers["x-esp-network-telemetry"] == "paused"
        assert client.put(policy, json={"expected_revision": 1, "network_enabled": True}, headers=admin_headers).json() == {"revision": 2, "network_enabled": True}
        assert client.post(batch_url, json=[second]).status_code == 401
        assert client.post(batch_url, json=[second, second], headers=auth).status_code == 422
        batch = [{**observation, "local_port": 444}, second]
        expected = {"accepted": [second["observation_id"]], "conflicts": [observation["observation_id"]]}
        assert client.post(batch_url, json=batch, headers=auth).json() == expected
        assert client.post(batch_url, json=batch, headers=auth).json() == expected
        assert client.get("/api/v1/network-observations", headers=auth).status_code == 401
        listing = client.get("/api/v1/network-observations", headers=viewer_headers)
        assert listing.status_code == 200
        assert [(row["hostname"], row["local_address"]) for row in listing.json()] == [("test-host", "2001:db8::1")] * 2
        received = {row["observation_id"]: datetime.fromisoformat(row["received_at"]) for row in listing.json()}
        assert all(timestamp.tzinfo is not None for timestamp in received.values())
        assert client.post(batch_url, json=[second], headers=auth).json() == {"accepted": [second["observation_id"]], "conflicts": []}
        replay_listing = client.get("/api/v1/network-observations", headers=viewer_headers)
        assert {row["observation_id"]: datetime.fromisoformat(row["received_at"]) for row in replay_listing.json()} == received
        filtered = client.get(f"/api/v1/network-observations?endpoint_id={device}&tcp_port=443", headers=viewer_headers)
        assert [row["endpoint_id"] for row in filtered.json()] == [device] * 2
        assert client.get(f"/api/v1/network-observations?endpoint_id={device}&tcp_port=22", headers=viewer_headers).json() == []
        assert client.get(f"/api/v1/network-observations?endpoint_id={uuid4()}", headers=viewer_headers).json() == []
        foreign_tenant, foreign_device = uuid4(), uuid4()
        with engine.begin() as db:
            db.execute(text("INSERT INTO organizations (id, name) VALUES (:id, 'Other test tenant')"), {"id": foreign_tenant})
            db.execute(text("""
                INSERT INTO endpoints (organization_id, id, installation_id, hostname)
                VALUES (:tenant, :device, :installation, 'foreign-host')
            """), {"tenant": foreign_tenant, "device": foreign_device, "installation": uuid4()})
            db.execute(text("""
                INSERT INTO network_connection_observations (
                    organization_id, endpoint_id, observation_id, observed_at,
                    observation_source, transport, local_address, local_port
                ) VALUES (:tenant, :device, :observation, now(), 'socket_snapshot', 'tcp', '192.0.2.1', 22)
            """), {"tenant": foreign_tenant, "device": foreign_device, "observation": uuid4()})
        assert client.get("/api/v1/endpoints?q=foreign-host", headers=viewer_headers).json() == []
        assert client.get(f"/api/v1/network-observations?endpoint_id={foreign_device}", headers=viewer_headers).json() == []
        detections = f"/api/v1/endpoints/{device}/network-findings"
        assert client.get(detections, headers=auth).status_code == 401
        assert client.get(detections, headers=viewer_headers).json()["findings"] == []
        process_started = datetime.now(UTC).replace(microsecond=123456) - timedelta(seconds=10)
        sample = [
            {**observation, "observation_id": str(uuid4()), "remote_address": "2001:db8::2",
             "remote_port": port, "process_id": 42, "process_started_at": process_started.timestamp()}
            for port in [*range(1000, 1015), 1000]
        ]
        assert client.post(batch_url, json=sample, headers=auth).status_code == 200
        report = client.get(detections, headers=viewer_headers)
        assert report.status_code == 200
        finding, = report.json()["findings"]
        assert datetime.fromisoformat(finding["process_started_at"]) == process_started
        observed = client.get("/api/v1/network-observations", headers=viewer_headers).json()
        assert any(
            row["process_id"] == 42 and datetime.fromisoformat(row["process_started_at"]) == process_started
            for row in observed
        )
        assert (finding["rule_id"], finding["distinct_values"], finding["process_id"]) == (
            "destination-port-fanout", 15, 42,
        )
        assert client.get(
            f"/api/v1/endpoints/{foreign_device}/network-findings", headers=viewer_headers,
        ).json()["findings"] == []

        assert client.get(overview, headers=viewer_headers).json()["enrolled"] == 1
        with engine.begin() as db:
            row = db.execute(text("""
                SELECT endpoint_id, agent_version FROM endpoint_heartbeats WHERE organization_id = :tenant
            """), {"tenant": tenant}).one()
            assert str(row.endpoint_id) == enrolled.json()["endpoint_id"]
            assert row.agent_version == "1"
            db.execute(text("""
                UPDATE endpoints SET revoked_at = now() WHERE organization_id = :tenant
            """), {"tenant": tenant})
        assert client.post("/api/v1/agent/heartbeat", json={"agent_version": "2"}, headers=auth).status_code == 401
        assert client.post(network_url, json=observation, headers=auth).status_code == 401
    engine.dispose()
