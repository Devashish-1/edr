import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

const configuredOrigin = import.meta.env.VITE_ESP_API_ORIGIN?.trim();
function resolveApiOrigin(value: string | undefined): string | null {
  if (!value) return "";
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value.replace(/\/$/, "") ? url.origin : null;
  } catch {
    return null;
  }
}
const apiOrigin = resolveApiOrigin(configuredOrigin);

type Endpoint = {
  endpoint_id: string;
  hostname: string;
  agent_version: string | null;
  last_seen: string | null;
  status: string;
  event_log_summary: { system_critical_errors: number; application_critical_errors: number } | null;
  event_log_reported_at: string | null;
  machine_health: { memory_total_bytes: number; memory_available_bytes: number; uptime_seconds: number; logical_processors: number } | null;
  machine_health_reported_at: string | null;
};

type Observation = {
  endpoint_id: string;
  observation_id: string;
  hostname: string;
  observed_at: string;
  observation_source: string;
  transport: string;
  local_address: string;
  local_port: number;
  remote_address: string | null;
  remote_port: number | null;
  process_id: number | null;
};

function socket(address: string, port: number | null) {
  const host = address.includes(":") ? "[" + address + "]" : address;
  return port === null ? host : host + ":" + port;
}

function Inventory() {
  const [token, setToken] = useState("");
  const [rows, setRows] = useState<Endpoint[] | null>(null);
  const [observations, setObservations] = useState<Observation[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [viewer, setViewer] = useState<{ token: string } | null>(null);

  function load(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (apiOrigin === null) {
      setError("The deployed API origin must be an HTTPS origin without a path.");
      return;
    }
    setViewer({ token });
    setError("");
    setRows(null);
    setObservations(null);
    setLoading(true);
  }

  useEffect(() => {
    if (!viewer || apiOrigin === null) return;
    const controller = new AbortController();
    const options = { signal: controller.signal, headers: { Authorization: "Bearer " + viewer.token } };
    let next: number | undefined;
    async function refresh() {
      try {
        const [inventory, network] = await Promise.all([
          fetch(apiOrigin + "/api/v1/endpoints", { ...options, redirect: "error" }),
          fetch(apiOrigin + "/api/v1/network-observations", { ...options, redirect: "error" }),
        ]);
        if (inventory.status === 401 || network.status === 401) {
          setRows(null);
          setObservations(null);
          setError("Viewer token rejected.");
          return;
        }
        if (!inventory.ok || !network.ok) throw new Error("Monitoring data is unavailable.");
        const [endpoints, observations] = await Promise.all([inventory.json(), network.json()]);
        if (controller.signal.aborted) return;
        setRows(endpoints);
        setObservations(observations);
        setError("");
      } catch (failure) {
        if (controller.signal.aborted) return;
        setError(failure instanceof Error ? failure.message : "Could not refresh monitoring data.");
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
      next = window.setTimeout(refresh, 30_000);
    }
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(next);
    };
  }, [viewer]);

  return <main>
    <header><p>ESP / Fleet management</p><h1>Endpoint inventory</h1></header>
    <form onSubmit={load}>
      <label htmlFor="token">Read-only viewer token</label>
      <input id="token" type="password" autoComplete="off" value={token}
        onChange={(event) => setToken(event.target.value)} required />
      <button disabled={loading}>{loading ? "Loading…" : "Load endpoints"}</button>
    </form>
    {error && <p role="alert">{error}</p>}
    {rows?.length === 0 && <p>No enrolled endpoints in this organization.</p>}
    {!!rows?.length && <div className="table-wrap"><table>
      <caption>Latest enrolled endpoints (up to 100)</caption>
      <thead><tr><th>Host / endpoint ID</th><th>Status</th><th>Agent</th><th>Last heartbeat</th><th>Windows event errors</th><th>Machine health</th></tr></thead>
      <tbody>{rows.map((endpoint) => <tr key={endpoint.endpoint_id}>
        <td>{endpoint.hostname}<small>{endpoint.endpoint_id}</small></td>
        <td>{endpoint.status}</td><td>{endpoint.agent_version ?? "Not reported"}</td>
        <td>{endpoint.last_seen ? new Date(endpoint.last_seen).toLocaleString() : "Not reported"}</td>
        <td>{endpoint.event_log_summary ? <>
          System: {endpoint.event_log_summary.system_critical_errors === 100 ? "100+" : endpoint.event_log_summary.system_critical_errors}
          {" / Application: "}{endpoint.event_log_summary.application_critical_errors === 100 ? "100+" : endpoint.event_log_summary.application_critical_errors}
          <small>Five-minute sample{endpoint.event_log_reported_at && " · " + new Date(endpoint.event_log_reported_at).toLocaleString()}</small>
        </> : "Not reported"}</td>
        <td>{endpoint.machine_health ? <>
          {endpoint.machine_health.logical_processors} logical CPUs
          <small>{(endpoint.machine_health.memory_available_bytes / 2 ** 30).toFixed(1)} / {(endpoint.machine_health.memory_total_bytes / 2 ** 30).toFixed(1)} GiB available</small>
          <small>Uptime: {Math.floor(endpoint.machine_health.uptime_seconds / 60).toLocaleString()} min
            {endpoint.machine_health_reported_at && " · " + new Date(endpoint.machine_health_reported_at).toLocaleString()}</small>
        </> : "Not reported"}</td>
      </tr>)}</tbody>
    </table></div>}
    {observations !== null && <section>
      <h2>Network observations</h2>
      {observations.length === 0 ? <p>No network metadata has been reported.</p> :
        <div className="table-wrap"><table>
          <caption>Latest 100 observations. Socket snapshots do not show every connection.</caption>
          <thead><tr><th>Host</th><th>Source</th><th>Protocol</th><th>Local</th><th>Remote</th><th>PID</th><th>Observed</th></tr></thead>
          <tbody>{observations.map((row) => <tr key={row.endpoint_id + row.observation_id}>
            <td>{row.hostname}</td><td>{row.observation_source === "socket_snapshot" ? "Socket snapshot" : "OS event"}</td>
            <td>{row.transport.toUpperCase()}</td><td>{socket(row.local_address, row.local_port)}</td>
            <td>{row.remote_address === null ? "Not reported" : socket(row.remote_address, row.remote_port)}</td>
            <td>{row.process_id ?? "Not reported"}</td><td>{new Date(row.observed_at).toLocaleString()}</td>
          </tr>)}</tbody>
        </table></div>}
    </section>}
  </main>;
}

const root = document.getElementById("root");
if (root) createRoot(root).render(<Inventory />);
