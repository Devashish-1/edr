import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { readFile, readdir } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import { setTimeout as pause } from "node:timers/promises";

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
const enrollment = randomBytes(32).toString("base64url");
const origin = "http://127.0.0.1:58080/";
const children = [];

function start(command, args, options) {
  const child = spawn(command, args, { ...options, windowsHide: true });
  children.push(child);
  return child;
}

async function until(get, label) {
  for (let attempt = 0; attempt < 60; attempt++) {
    const result = await get();
    if (result) return result;
    await pause(500);
  }
  throw new Error("Timed out waiting for " + label);
}

try {
  const migrations = path.join(root, "database", "migrations");
  for (const name of (await readdir(migrations)).filter((file) => file.endsWith(".sql")).sort()) {
    await db.exec(await readFile(path.join(migrations, name), "utf8"));
  }
  await db.query("INSERT INTO organizations (id, name) VALUES ($1, 'Local smoke test')", [organization]);
  await db.query("INSERT INTO endpoint_groups (organization_id, id, name) VALUES ($1, $2, 'Local Windows')", [organization, group]);
  await db.query(`
    INSERT INTO enrollment_tokens (organization_id, group_id, token_digest, expires_at)
    VALUES ($1, $2, $3, now() + interval '5 minutes')
  `, [organization, group, createHash("sha256").update(enrollment).digest()]);
  await socket.start();
  const httpLogs = process.env.ESP_TEST_HTTP_LOGS === "1" ? [] : ["--no-access-log"];
  start(path.join(root, ".venv", "Scripts", "python.exe"),
    ["-m", "uvicorn", "app.main:create_app", "--factory", "--host", "127.0.0.1", "--port", "58080", ...httpLogs], {
      cwd: path.join(root, "apps", "management-api"),
      stdio: ["ignore", "inherit", "inherit"],
      env: {
        ...process.env, ESP_DATABASE_URL: "postgresql+psycopg://postgres@127.0.0.1:55439/postgres?sslmode=disable",
        ESP_VIEWER_ORGANIZATION_ID: organization, ESP_VIEWER_TOKEN: viewer,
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
  const agent = start(path.join(root, "apps", "endpoint-agent", "target", "release", "esp-agent.exe"), ["--monitor-network"], {
    stdio: ["pipe", "inherit", "inherit"],
    env: { ...process.env, ESP_SERVER_URL: origin, ESP_INSTALLATION_ID: randomUUID() },
  });
  agent.stdin.end(enrollment + "\n");
  const headers = { Authorization: "Bearer " + viewer };
  const [endpoint, observations] = await until(async () => {
    if (agent.exitCode !== null) throw new Error("Agent exited before reporting telemetry");
    const [fleet, network] = await Promise.all([
      fetch(new URL("api/v1/endpoints", origin), { headers }),
      fetch(new URL("api/v1/network-observations", origin), { headers }),
    ]);
    const [endpoints, rows] = await Promise.all([fleet.json(), network.json()]);
    const first = endpoints[0];
    return first?.status === "online" && first.event_log_summary && first.machine_health && rows.length > 0 ? [first, rows] : null;
  }, "real Windows heartbeat, event counts, machine health and socket records");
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
  console.log(`PASS: real Windows agent reported ${observations.length} socket observations, event counts, and machine health to the API serving the dashboard`);
  console.log(`PASS: Windows audit reported ${snapshot.audit.software.length} registry applications and ${snapshot.audit.sources.length} source statuses`);
  console.log("Source coverage:", snapshot.audit.sources.map((row) => row.source + "=" + row.state).join(", "));
} finally {
  for (const child of children.reverse()) {
    if (child.exitCode === null && child.pid) {
      const exit = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await exit;
    }
  }
  await socket.stop();
  await db.close();
}
