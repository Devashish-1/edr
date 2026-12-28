import { randomBytes, randomUUID } from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { mkdtemp, readFile, readdir, rmdir, unlink } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import { promisify } from "node:util";

const root = process.cwd();
const modules = process.env.ESP_TEST_NODE_MODULES;
if (process.platform !== "win32" || !modules) {
  throw new Error("Run on Windows from the repository root with ESP_TEST_NODE_MODULES set to a directory containing PGlite and pglite-socket.");
}
const require = createRequire(import.meta.url);
const { PGlite } = require(path.join(modules, "@electric-sql/pglite"));
const { PGLiteSocketServer } = require(path.join(modules, "@electric-sql/pglite-socket"));
const db = await PGlite.create();
const socket = new PGLiteSocketServer({ db, host: "127.0.0.1", port: 55439, maxConnections: 5 });
const organization = randomUUID();
const group = randomUUID();
const viewer = randomBytes(32).toString("base64url");
const policyAdmin = randomBytes(32).toString("base64url");
const verifyPolicy = process.env.ESP_TEST_POLICY === "1";
const origin = "http://127.0.0.1:58080/";
const children = [];
const spoolDir = await mkdtemp(path.join(tmpdir(), "esp-smoke-spool-"));
const spoolPath = path.join(spoolDir, "observations.sqlite");
const simulateLostAck = process.env.ESP_TEST_LOST_ACK === "1";
let committedBatch;
let replayVerified = false;
const proxy = createServer(async (request, response) => {
  try {
    if (request.method !== "POST" || ![
      "/api/v1/agent/enroll", "/api/v1/agent/heartbeat", "/api/v1/agent/network-observations/batch",
    ].includes(request.url)) {
      response.writeHead(404).end();
      return;
    }
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const upstream = await fetch(new URL(request.url, origin), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(request.headers.authorization ? { Authorization: request.headers.authorization } : {}),
      },
      body,
    });
    const output = await upstream.text();
    if (upstream.ok && request.url.endsWith("/batch")) {
      const sent = JSON.parse(body).map((item) => item.observation_id);
      const acknowledged = JSON.parse(output).accepted;
      if (!committedBatch && sent.every((id) => acknowledged.includes(id))) {
        committedBatch = sent;
        response.writeHead(503).end();
        return;
      }
      replayVerified ||= committedBatch?.every((id, index) => sent[index] === id && acknowledged.includes(id));
    }
    response.writeHead(upstream.status, { "Content-Type": "application/json" }).end(output);
  } catch {
    response.writeHead(502).end();
  }
});

function start(command, args, options) {
  const child = spawn(command, args, { ...options, windowsHide: true });
  children.push(child);
  return child;
}

async function until(get, label, attempts = 60) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    const result = await get();
    if (result) return result;
    await pause(500);
  }
  throw new Error("Timed out waiting for " + label);
}

try {
  const migrations = path.join(root, "database", "migrations");
  for (const name of (await readdir(migrations)).filter((file) => file.endsWith(".sql")).sort()) {
    if (process.env.ESP_TEST_PRE_POLICY_SCHEMA === "1" && name >= "0005") continue;
    await db.exec(await readFile(path.join(migrations, name), "utf8"));
  }
  await db.query("INSERT INTO organizations (id, name) VALUES ($1, 'Local smoke test')", [organization]);
  await db.query("INSERT INTO endpoint_groups (organization_id, id, name) VALUES ($1, $2, 'Local Windows')", [organization, group]);
  await socket.start();
  const python = path.join(root, ".venv", "Scripts", "python.exe");
  const { stdout } = await promisify(execFile)(python, ["-c", `
import sys
from uuid import UUID
import psycopg
from scripts.issue_seed_link import issue_seed_link
with psycopg.connect('postgresql://postgres@127.0.0.1:55439/postgres?sslmode=disable') as db:
    link = issue_seed_link(db, 'https://esp.example', UUID(sys.argv[1]), UUID(sys.argv[2]))
print(link)
`, organization, group], { cwd: root });
  const seedLink = new URL(stdout.trim());
  const httpLogs = process.env.ESP_TEST_HTTP_LOGS === "1" ? [] : ["--no-access-log"];
  start(python,
    ["-m", "uvicorn", "app.main:create_app", "--factory", "--host", "127.0.0.1", "--port", "58080", ...httpLogs], {
      cwd: path.join(root, "apps", "management-api"),
      stdio: ["ignore", "inherit", "inherit"],
      env: {
        ...process.env, ESP_DATABASE_URL: "postgresql+psycopg://postgres@127.0.0.1:55439/postgres?sslmode=disable",
        ESP_VIEWER_ORGANIZATION_ID: organization, ESP_VIEWER_TOKEN: viewer,
        ESP_POLICY_ADMIN_ORGANIZATION_ID: organization, ESP_POLICY_ADMIN_TOKEN: policyAdmin,
        ESP_TELEMETRY_POLICY_ENABLED: verifyPolicy ? "1" : "0",
        ESP_CONSOLE_DIR: path.join(root, "apps", "web-console", "dist"),
      },
    });
  await until(async () => {
    const response = await fetch(new URL("health/ready", origin)).catch(() => null);
    return response?.ok;
  }, "API readiness");
  const page = await fetch(origin);
  if (!page.ok || !(await page.text()).includes("ESP Endpoint Inventory")) {
    throw new Error("API did not serve the built dashboard");
  }
  if (simulateLostAck) {
    await new Promise((resolve, reject) => {
      proxy.once("error", reject);
      proxy.listen(0, "127.0.0.1", resolve);
    });
  }
  const setNetworkPolicy = async (revision, enabled) => {
    const response = await fetch(new URL("api/v1/admin/telemetry-policy", origin), {
      method: "PUT",
      headers: { Authorization: "Bearer " + policyAdmin, "Content-Type": "application/json" },
      body: JSON.stringify({ expected_revision: revision, network_enabled: enabled }),
    });
    if (!response.ok) throw new Error(`Policy update failed: ${response.status}`);
  };
  if (verifyPolicy) await setNetworkPolicy(0, false);
  const agentOrigin = simulateLostAck ? `http://127.0.0.1:${proxy.address().port}/` : origin;
  const agent = start(process.env.ESP_TEST_AGENT ?? path.join(root, "apps", "endpoint-agent", "target", "release", "esp-agent.exe"), ["--monitor-network"], {
    stdio: ["pipe", "inherit", "inherit"],
    env: { ...process.env, ESP_SERVER_URL: agentOrigin,
      ESP_INSTALLATION_ID: randomUUID(), ESP_EVENT_SPOOL: spoolPath },
  });
  agent.stdin.end(new URL(seedLink.pathname + seedLink.hash, agentOrigin).href + "\n");
  const headers = { Authorization: "Bearer " + viewer };
  if (verifyPolicy) {
    await until(async () => {
      const response = await fetch(new URL("api/v1/endpoints", origin), { headers });
      return (await response.json())[0]?.machine_health;
    }, "heartbeat while network policy is paused");
    await pause(1_000);
    const response = await fetch(new URL("api/v1/network-observations", origin), { headers });
    if (!response.ok || (await response.json()).length !== 0) throw new Error("Paused agent uploaded socket observations");
    console.log("PASS: real Windows agent sent machine health while network telemetry was paused");
    await setNetworkPolicy(1, true);
  }
  const [endpoint, observations] = await until(async () => {
    if (agent.exitCode !== null) throw new Error("Agent exited before reporting telemetry");
    const [fleet, network] = await Promise.all([
      fetch(new URL("api/v1/endpoints", origin), { headers }),
      fetch(new URL("api/v1/network-observations", origin), { headers }),
    ]);
    const [endpoints, rows] = await Promise.all([fleet.json(), network.json()]);
    const first = endpoints[0];
    return first?.status === "online" && first.event_log_summary && first.machine_health && rows.length > 0 ? [first, rows] : null;
  }, "real Windows heartbeat, event counts, machine health and socket records", simulateLostAck || verifyPolicy ? 180 : 60);
  const replay = await fetch(new URL("api/v1/agent/enroll", origin), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ installation_id: randomUUID(), hostname: endpoint.hostname, token: seedLink.hash.slice(1) }),
  });
  if (replay.status !== 401) throw new Error("A consumed seed link could be replayed");
  console.log("PASS: the server-issued seed registered one Windows agent and rejected reuse");
  if (!observations.every((row) => row.endpoint_id === endpoint.endpoint_id && row.observation_source === "socket_snapshot")) {
    throw new Error("Network observations were not linked to the enrolled endpoint");
  }
  const snapshot = await until(async () => {
    const response = await fetch(new URL("api/v1/endpoints/" + endpoint.endpoint_id + "/audit", origin), { headers });
    if (!response.ok) throw new Error("Audit read endpoint failed");
    return await response.json();
  }, "Windows inventory and audit snapshot");
  if (!snapshot.audit.software?.length || snapshot.audit.sources.length !== 8) {
    throw new Error("Windows software inventory or audit source status was absent");
  }
  const overviewResponse = await fetch(new URL("api/v1/fleet/overview", origin), { headers });
  if (!overviewResponse.ok) throw new Error("Fleet overview failed");
  const overview = await overviewResponse.json();
  if (overview.enrolled !== 1 || overview.online !== 1 || overview.offline !== 0) {
    throw new Error("Fleet overview did not count the real Windows endpoint");
  }
  console.log("PASS: fleet overview counted the enrolled Windows agent as online");
  console.log(`PASS: real Windows agent reported ${observations.length} socket observations, event counts, and machine health to the API serving the dashboard`);
  console.log(`PASS: Windows audit reported ${snapshot.audit.software.length} registry applications and ${snapshot.audit.sources.length} source statuses`);
  console.log("Source coverage:", snapshot.audit.sources.map((row) => row.source + "=" + row.state).join(", "));
  if (process.env.ESP_TEST_EVENT_TIMELINE === "1") {
    const timeline = await until(async () => {
      const response = await fetch(new URL(`api/v1/endpoints/${endpoint.endpoint_id}/event-timeline`, origin), { headers });
      if (!response.ok) throw new Error(`Timeline read failed: ${response.status}`);
      return await response.json();
    }, "real Windows event timeline");
    if (timeline.sources.length !== 8 || !timeline.sources.some((row) => row.source === "kernel" && row.state === "available")) {
      throw new Error("Expected all Windows event source states and a readable kernel source");
    }
    console.log("PASS: live Windows timeline arrived independently of the full inventory heartbeat");
  }
  if (simulateLostAck) {
    await until(() => replayVerified, "acknowledged replay after dropped response", 180);
    console.log(`PASS: the agent retried ${committedBatch.length} already-committed observations with identical IDs after the first acknowledgment was dropped`);
  }
} finally {
  for (const child of children.reverse()) {
    if (child.exitCode === null && child.pid) {
      const exit = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await exit;
    }
  }
  if (proxy.listening) await new Promise((resolve) => proxy.close(resolve));
  await socket.stop();
  await db.close();
  for (const suffix of ["", "-journal", "-wal", "-shm"]) {
    await unlink(spoolPath + suffix).catch((error) => { if (error.code !== "ENOENT") throw error; });
  }
  await rmdir(spoolDir);
}
