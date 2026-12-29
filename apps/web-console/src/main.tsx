import { useEffect, useId, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { HashRouter, Link, NavLink, Route, Routes, useLocation, useNavigate, useParams } from "react-router-dom";
import { LiveFeedShare, LiveFeedViewer } from "./live-support";
import { navigation } from "./navigation";
import "./style.css";

function resolveApiOrigin(value: string | undefined): string | null {
  if (!value) return "";
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === value.replace(/\/$/, "") ? url.origin : null;
  } catch {
    return null;
  }
}

const apiOrigin = resolveApiOrigin(import.meta.env.VITE_ESP_API_ORIGIN?.trim());
const pageSize = 25;
const maxFleetPage = 100_000 / pageSize;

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
  file_scan?: {
    completed_at: number;
    targets: number;
    scanned: number;
    failed: number;
    yara_hits: number;
    heuristic_hits: number;
    yara_sources_loaded: number;
    yara_sources_with_errors: number;
    configuration_error: boolean;
    selection_limited?: boolean;
  } | null;
  protection?: { antivirus: ProtectionHealth; firewall: ProtectionHealth } | null;
  protection_reported_at?: string | null;
};

type ProtectionHealth = "healthy" | "needs_attention" | "snoozed" | "not_monitored" | "unavailable";

const protectionHealthLabels: Record<ProtectionHealth, string> = {
  healthy: "Healthy",
  needs_attention: "Needs attention",
  snoozed: "Snoozed",
  not_monitored: "Not monitored",
  unavailable: "Unavailable",
};

type AuditSnapshot = {
  audit: {
    software: { name: string; version: string }[] | null;
    software_truncated: boolean;
    software_changes?: { action: "installed" | "uninstalled"; software: { name: string; version: string }; observed_at: number }[] | null;
    process_activity?: AuditSource | null;
    protected_folder_activity?: AuditSource | null;
    canary?: { state: "intact" | "changed" | "missing" | "unavailable" | "invalid_configuration" } | null;
    network_interfaces?: {
      truncated: boolean;
      interfaces: { index: number; alias: string; status: string; mtu: number; received_bytes: string; sent_bytes: string }[];
    } | null;
    process_inventory?: {
      processes: { pid: number; name: string; started_at: string | null; parent_pid: number | null }[];
      truncated: boolean;
    } | null;
    keyboard_devices: number | null;
    usb_device_nodes: number | null;
    sources: AuditSource[];
  };
  reported_at: string;
};

type AuditSource = { source: string; state: string; count: number | null; recent: { event_id: number; occurred_at: number }[] };

type Observation = {
  endpoint_id: string;
  observation_id: string;
  observed_at: string;
  received_at?: string;
  observation_source: string;
  transport: string;
  local_address: string;
  local_port: number;
  remote_address: string | null;
  remote_port: number | null;
  process_id: number | null;
  process_started_at?: string | null;
};

const categories = {
  overview: "Overview",
  network: "Network and ports",
  interfaces: "Network interfaces",
  detections: "Network detections",
  ssh: "SSH port observations",
  events: "Windows events",
  scans: "File scans",
  firewall: "Firewall health",
  canary: "File protection signals",
  software: "Software inventory",
  processes: "Process inventory",
  kernel: "Kernel events",
  terminal: "Terminal activity",
  usb: "USB devices",
  files: "File share access",
  installs: "Installations and removals",
  restrictions: "Restrictions",
  keyboard: "Keyboard devices",
} as const;
type Category = keyof typeof categories;

const auditCategories: Partial<Record<Category, { description: string; sources: [string, string][] }>> = {
  kernel: { description: "System events from Kernel-Power, Kernel-Boot and Kernel-General; not a kernel trace.", sources: [["kernel", "Kernel System events"]] },
  terminal: { description: "Windows PowerShell engine lifecycle events. No command text, shell history or other terminal sessions are captured.", sources: [["terminal", "PowerShell engine starts/stops"]] },
  usb: { description: "USB Hub3 Operational channel events; coverage requires that the Windows channel exists and is enabled.", sources: [["usb", "USB Hub3 events"]] },
  files: { description: "Windows Security event 5145, a detailed network share access check. This is not a completed transfer or an upload/download log.", sources: [["file_shares", "Network share access checks"]] },
  installs: { description: "Successful Windows Installer events. Non-MSI installers and historical user-specific changes are not included.", sources: [["install", "MSI installations"], ["remove", "MSI removals"]] },
  restrictions: { description: "Existing Windows block decisions only. This dashboard does not change AppLocker or Code Integrity policy.", sources: [["applocker", "AppLocker blocked EXE/DLL"], ["code_integrity", "Code Integrity blocks"]] },
};

const auditSourceStates: Record<string, string> = {
  disabled: "Windows channel disabled",
  access_denied: "Service lacks read access",
  missing: "Windows channel not present",
  unavailable: "Windows source unavailable",
};

type Resource<T> = { path: string; token: string; data: T | null; error: string };

function useResource<T>(token: string, path: string | null, interval = 30_000) {
  const [resource, setResource] = useState<Resource<T> | null>(null);
  const current = resource?.path === path && resource.token === token ? resource : null;
  useEffect(() => {
    if (!token || !path || apiOrigin === null) return;
    const requestPath = path;
    const url = apiOrigin + requestPath;
    const controller = new AbortController();
    let next: number | undefined;
    function publish(data: T | null, error = "") {
      if (!controller.signal.aborted) setResource({ path: requestPath, token, data, error });
    }
    async function refresh() {
      try {
        const response = await fetch(url, {
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(45_000)]),
          headers: { Authorization: "Bearer " + token },
          redirect: "error",
        });
        if (response.status === 401) {
          publish(null, "Viewer token rejected.");
          return;
        }
        if (!response.ok) throw new Error();
        publish(await response.json());
      } catch {
        publish(null, "Could not load monitoring data. Retrying automatically.");
      }
      if (!controller.signal.aborted) next = window.setTimeout(() => void refresh(), interval);
    }
    void refresh();
    return () => {
      controller.abort();
      window.clearTimeout(next);
    };
  }, [token, path, interval]);
  return current;
}

function date(value: string | null) {
  return value ? new Date(value).toLocaleString() : "Not reported";
}

function socket(address: string, port: number | null) {
  const host = address.includes(":") ? "[" + address + "]" : address;
  return port === null ? host : host + ":" + port;
}

const viewerStorageKey = `esp.viewer:${apiOrigin ?? "unconfigured"}`;

function readSavedViewerToken() {
  try { return localStorage.getItem(viewerStorageKey) ?? ""; }
  catch { return ""; }
}

function TokenForm({ onSubmit, onClear }: { onSubmit: (token: string) => void; onClear: () => void }) {
  const [saved, setSaved] = useState(readSavedViewerToken);
  const [token, setToken] = useState(saved);
  const [remember, setRemember] = useState(Boolean(saved));
  const [revealed, setRevealed] = useState(false);
  const [notice, setNotice] = useState("");
  async function paste() {
    try {
      const value = (await navigator.clipboard.readText()).trim();
      if (!value) { setNotice("Clipboard is empty."); return; }
      setToken(value);
      setNotice("Token pasted.");
    } catch { setNotice("Clipboard access unavailable. Use Ctrl+V in the token field."); }
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(token.trim());
      setNotice("Token copied. Anyone with it can read this organization's telemetry.");
    } catch { setNotice("Clipboard access unavailable. Select the token and use Ctrl+C."); }
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!token.trim()) return;
    if (apiOrigin === null) { setNotice("The management API must use a valid HTTPS origin."); return; }
    setRevealed(false);
    const value = token.trim();
    try {
      if (remember) localStorage.setItem(viewerStorageKey, value);
      else localStorage.removeItem(viewerStorageKey);
      setSaved(remember ? value : "");
      setNotice(remember ? "Token saved in this browser." : "Token not saved.");
    } catch { setNotice("Browser storage unavailable. The token can still be used for this visit."); }
    onSubmit(value);
  }
  function forget() {
    setToken("");
    setRevealed(false);
    setRemember(false);
    onClear();
    try {
      localStorage.removeItem(viewerStorageKey);
      setSaved("");
      setNotice("Saved token removed from this browser.");
    } catch { setNotice("Could not remove the saved token. Clear this site's browser data."); }
  }
  return <form className="token-form" onSubmit={submit}>
    <label htmlFor="viewer-token">Read-only viewer token</label>
    <div className="token-controls">
      <div className="token-input">
        <input id="viewer-token" type={revealed ? "text" : "password"} autoComplete="off" spellCheck={false}
          value={token} onChange={(event) => setToken(event.target.value)} required />
        <button className="eye" type="button" aria-label={revealed ? "Hide token" : "Show token"} aria-controls="viewer-token"
          onClick={() => setRevealed(!revealed)} title={revealed ? "Hide token" : "Show token"}>
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
            <path d="M2 12s3.6-6 10-6 10 6 10 6-3.6 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="2.5"/>
            {revealed && <path d="m4 4 16 16"/>}
          </svg>
        </button>
      </div>
      <button className="secondary" type="button" onClick={() => void paste()}>Paste</button>
      <button className="secondary" type="button" disabled={!token.trim()} onClick={() => void copy()}>Copy</button>
      <button type="submit">Load endpoints</button>
    </div>
    <div className="viewer-storage">
      <label><input type="checkbox" checked={remember} onChange={(event) => setRemember(event.target.checked)} /> Remember on this browser</label>
      {saved && <button className="secondary" type="button" onClick={forget}>Forget saved token</button>}
    </div>
    <small role="status">{notice}</small>
  </form>;
}

function Pager({ page, onChange, hasNext }: { page: number; onChange: (page: number) => void; hasNext: boolean }) {
  return <div className="pager">
    <button type="button" className="secondary" disabled={page === 0} onClick={() => onChange(page - 1)}>Previous</button>
    <span>Page {page + 1}</span>
    <button type="button" className="secondary" disabled={!hasNext} onClick={() => onChange(page + 1)}>Next</button>
  </div>;
}

function Connections({ token, endpoint, ssh }: { token: string; endpoint: Endpoint; ssh: boolean }) {
  const [page, setPage] = useState(0);
  const query = new URLSearchParams({ endpoint_id: endpoint.endpoint_id, limit: String(pageSize + 1), offset: String(page * pageSize) });
  if (ssh) query.set("tcp_port", "22");
  const result = useResource<Observation[]>(token, "/api/v1/network-observations?" + query, page === 0 ? 30_000 : 900_000);
  const rows = result?.data?.filter((row) => row.endpoint_id === endpoint.endpoint_id && (!ssh ||
    (row.transport === "tcp" && (row.local_port === 22 || row.remote_port === 22))));
  return <>
    <p className="muted">{ssh ? "TCP port 22 observations only. A port match does not verify SSH authentication, user, or session contents." :
      "Sampled socket metadata. This is not packet capture and does not include every connection."}</p>
    {!result ? <p role="status">Loading observations…</p> : result.error ? <p role="alert">{result.error}</p> :
      !rows?.length ? <p>No matching observations for this device.</p> :
        <div className="table-wrap"><table>
          <thead><tr><th>Observed on device</th><th>Received by server</th><th>Protocol</th><th>Local</th><th>Remote</th><th>PID</th><th>Source</th></tr></thead>
          <tbody>{rows.slice(0, pageSize).map((row) => <tr key={row.observation_id}>
            <td>{date(row.observed_at)}</td><td>{date(row.received_at ?? null)}</td><td>{row.transport.toUpperCase()}</td>
            <td>{socket(row.local_address, row.local_port)}</td>
            <td>{row.remote_address ? socket(row.remote_address, row.remote_port) : "Not reported"}</td>
            <td>{row.process_id ?? "—"}{row.process_started_at && <small className="identifier">Started {date(row.process_started_at)}</small>}</td><td>{row.observation_source === "socket_snapshot" ? "Socket sample" : "OS event"}</td>
          </tr>)}</tbody>
        </table></div>}
    <Pager page={page} onChange={setPage} hasNext={(rows?.length ?? 0) > pageSize} />
  </>;
}

function NetworkFindings({ token, endpoint }: { token: string; endpoint: Endpoint }) {
  const result = useResource<{
    window_minutes: number;
    observations_evaluated: number;
    sample_limited: boolean;
    findings: {
      rule_id: "destination-port-fanout" | "destination-host-fanout";
      process_id: number;
      process_started_at: string | null;
      target: string;
      distinct_values: number;
      first_seen: string;
      last_seen: string;
    }[];
  }>(token, `/api/v1/endpoints/${endpoint.endpoint_id}/network-findings`);
  const report = result?.data;
  return <>
    <p className="muted">Scan-like TCP patterns inferred from socket metadata. A finding is not proof of malicious activity and does not trigger a block.</p>
    {!result && <p role="status">Loading network detections…</p>}
    {result?.error && <p role="alert">{result.error}</p>}
    {report && <>
      <p>Evaluated {report.observations_evaluated.toLocaleString()} eligible observations from the last {report.window_minutes} minutes.
        {report.sample_limited && " Sample limit reached; coverage is partial."}</p>
      {!report.findings.length && <p>{report.observations_evaluated ? "No patterns matched." : "No recent observations with process identity."}</p>}
      {report.findings.length > 0 && <ul>{report.findings.map(finding => <li
        key={`${finding.rule_id}:${finding.process_id}:${finding.process_started_at}:${finding.target}`}>
        <strong>{finding.rule_id === "destination-port-fanout"
          ? `${finding.distinct_values} distinct ports on ${finding.target}`
          : `${finding.distinct_values} distinct hosts on TCP port ${finding.target}`}</strong>
        {" · "}PID {finding.process_id} ({finding.process_started_at ? "started " + date(finding.process_started_at) : "start time unavailable; PID may have been reused"})
        {" · "}{date(finding.first_seen)} to {date(finding.last_seen)}
      </li>)}</ul>}
    </>}
  </>;
}

function EventTimeline({ token, endpoint }: { token: string; endpoint: Endpoint }) {
  type Timeline = { sources: AuditSource[]; reported_at: string };
  const report = useResource<Timeline | null>(token, `/api/v1/endpoints/${endpoint.endpoint_id}/event-timeline`, 5000);
  const rows = report?.data?.sources.flatMap((source) => source.recent.map((event) => ({
    ...event, source: source.source,
  }))).sort((left, right) => right.occurred_at - left.occurred_at);
  const name = (source: string) => Object.values(auditCategories).flatMap((category) => category?.sources ?? [])
    .find(([key]) => key === source)?.[1] ?? source;
  return <section aria-label="Windows event timeline">
    <h3>Windows event timeline</h3>
    <p className="muted">Recent IDs from supported Windows channels. This is a sampled timeline, not a complete event log.</p>
    {!report ? <p>Loading timeline…</p> : report.error ? <p role="alert">{report.error}</p> : !report.data ?
      <p>No timeline received yet. This device may need an agent upgrade.</p> : <>
        <small>Received {date(report.data.reported_at)}</small>
        {report.data.sources.some((source) => source.state !== "available") && <ul>{report.data.sources.filter((source) => source.state !== "available").map((source) =>
          <li key={source.source}>{name(source.source)}: {auditSourceStates[source.state] ?? source.state}</li>)}</ul>}
        {!rows?.length ? <p>No matching events in the latest sample.</p> : <div className="table-wrap"><table>
          <thead><tr><th>Observed</th><th>Source</th><th>Event ID</th></tr></thead>
          <tbody>{rows.map((event, index) => <tr key={`${event.source}-${event.occurred_at}-${index}`}>
            <td>{date(new Date(event.occurred_at * 1000).toISOString())}</td><td>{name(event.source)}</td><td>{event.event_id}</td>
          </tr>)}</tbody>
        </table></div>}
      </>}
  </section>;
}

function UsbActivityFeed({ token, endpoint }: { token: string; endpoint: Endpoint }) {
  type UsbSnapshot = { reported_at: string; activity: { recent: { observed_at: number; connected: number; disconnected: number }[] } };
  const report = useResource<UsbSnapshot | null>(token, `/api/v1/endpoints/${endpoint.endpoint_id}/usb-activity`, 3000);
  return <section aria-label="Recent USB activity">
    <h3>Recent USB activity</h3>
    <p className="muted">Refreshes every 3 seconds. Counts are USB device nodes, not necessarily separate physical devices.</p>
    {!report ? <p>Loading USB activity…</p> : report.error ? <p role="alert">{report.error}</p> : !report.data ?
      <p>No changes received yet. Install the updated agent, then plug in or remove a USB device.</p> : <>
        <small>Received {date(report.data.reported_at)}</small>
        <div className="table-wrap"><table>
          <thead><tr><th>Observed</th><th>Connected nodes</th><th>Disconnected nodes</th></tr></thead>
          <tbody>{report.data.activity.recent.slice().reverse().map((event, index) => <tr key={`${event.observed_at}-${index}`}>
            <td>{date(new Date(event.observed_at * 1000).toISOString())}</td><td>{event.connected}</td><td>{event.disconnected}</td>
          </tr>)}</tbody>
        </table></div>
      </>}
  </section>;
}

function SoftwareChangeDraft({ endpoint, apps }: {
  endpoint: Endpoint;
  apps: NonNullable<AuditSnapshot["audit"]["software"]>;
}) {
  const [action, setAction] = useState("install");
  const [selection, setSelection] = useState("");
  const [packageId, setPackageId] = useState("");
  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState("");
  const selected = apps.find(({ name, version }) => JSON.stringify([name, version]) === selection);

  function exportDraft(event: FormEvent) {
    event.preventDefault();
    if (!reason.trim() || (action === "install" ? !packageId.trim() : !selected)) return;
    const draft = {
      status: "draft",
      created_at: new Date().toISOString(),
      endpoint_id: endpoint.endpoint_id,
      hostname: endpoint.hostname,
      action,
      approved_catalog_reference: action === "install" ? packageId.trim() : null,
      reported_installation: action === "install" ? null : selected,
      reason: reason.trim(),
    };
    const url = URL.createObjectURL(new Blob([JSON.stringify(draft, null, 2)], { type: "application/json" }));
    const download = document.createElement("a");
    download.href = url;
    download.download = "esp-software-change-draft.json";
    download.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice("Draft exported. No action was sent to the device.");
  }

  return <details className="remote-support">
    <summary>Prepare a software change</summary>
    <p>Export a draft for review before applying it through your Windows management tool. Inventory names are not verified package or publisher identities.</p>
    <form onSubmit={exportDraft}>
      <label>Action <select value={action} onChange={(event) => { setAction(event.target.value); setNotice(""); }}>
        <option value="install">Install approved package</option>
        <option value="uninstall">Uninstall reported application</option>
        <option value="block">Review application block</option>
      </select></label>
      {action === "install" ? <label>Package catalog reference <input value={packageId} maxLength={160}
        onChange={(event) => setPackageId(event.target.value)} required /></label> :
        <label>Reported application <select value={selection} onChange={(event) => setSelection(event.target.value)} required>
          <option value="">Select an application</option>
          {apps.map(({ name, version }) => {
            const identity = JSON.stringify([name, version]);
            return <option key={identity} value={identity}>{name}{version ? ` — ${version}` : ""}</option>;
          })}
        </select></label>}
      <label>Reason or policy reference <input value={reason} maxLength={400}
        onChange={(event) => setReason(event.target.value)} required /></label>
      <button type="submit">Export review draft</button>
    </form>
    {notice && <p role="status">{notice}</p>}
  </details>;
}

function AuditDetails({ token, endpoint, category, isAdmin }: { token: string; endpoint: Endpoint; category: Category; isAdmin: boolean }) {
  const snapshot = useResource<AuditSnapshot>(token, "/api/v1/endpoints/" + endpoint.endpoint_id + "/audit");
  if (!snapshot) return <p role="status">Loading Windows audit snapshot…</p>;
  if (snapshot.error) return <p role="alert">{snapshot.error}</p>;
  if (!snapshot.data) return <p>No audit snapshot received. This device may be running an older agent.</p>;
  const { audit, reported_at } = snapshot.data;
  const reported = <small>Snapshot received {date(reported_at)}</small>;
  if (category === "canary") {
    const state = audit.canary?.state;
    const activity = audit.protected_folder_activity;
    const labels = {
      intact: "Matches baseline",
      changed: "File contents changed",
      missing: "File not found",
      unavailable: "Integrity check unavailable",
      invalid_configuration: "Invalid canary configuration",
    };
    return <>
      <h4>Canary integrity</h4>
      <p>{state ? labels[state] : "No canary check reported."}</p>
      {reported}
      <p className="muted">A changed or missing canary is an investigation signal, not a ransomware verdict.</p>
      <h4>Windows Controlled Folder Access</h4>
      {!activity ? <p>No Defender audit status reported.</p> : activity.state !== "available"
        ? <p>Defender event log: {activity.state.replaceAll("_", " ")}.</p>
        : activity.recent.length === 0 ? <p>No recent audit or block events reported. This does not verify that protection is enabled.</p>
        : <ul>{activity.recent.map((event, index) => <li key={index}>
          {event.event_id === 1123 || event.event_id === 1127 ? "Blocked by Defender" : "Audited by Defender"}
          {" — "}{date(new Date(event.occurred_at * 1000).toISOString())} (event {event.event_id})
        </li>)}</ul>}
    </>;
  }
  if (category === "interfaces") {
    const snapshot = audit.network_interfaces;
    if (!snapshot) return <p>No interface snapshot available. The agent may be older or Windows could not read the interface table.</p>;
    return <>
      <p className="muted">Cumulative Windows interface counters. These are not transfer rates and may reset when an interface restarts.</p>
      {reported}
      {snapshot.truncated && <p>Snapshot limited to 64 interfaces.</p>}
      {!snapshot.interfaces.length ? <p>No interfaces reported.</p> : <div className="table-wrap"><table>
        <thead><tr><th>Interface</th><th>Index</th><th>Status</th><th>MTU (bytes)</th><th>Received (bytes)</th><th>Sent (bytes)</th></tr></thead>
        <tbody>{snapshot.interfaces.map((item, index) => <tr key={`${item.index}:${index}`}>
          <td>{item.alias || "Unnamed"}</td><td>{item.index}</td><td>{item.status}</td><td>{item.mtu}</td>
          <td>{BigInt(item.received_bytes).toLocaleString()}</td><td>{BigInt(item.sent_bytes).toLocaleString()}</td>
        </tr>)}</tbody>
      </table></div>}
    </>;
  }
  if (category === "processes") {
    const inventory = audit.process_inventory;
    const activity = audit.process_activity;
    const history = <section>
      <h4>Recent process start and exit events</h4>
      <p className="muted">Windows Security audit metadata only. Recent events do not identify individual processes and require process auditing and Security log access.</p>
      {!activity ? <p>No process audit status reported.</p> : activity.state !== "available"
        ? <p>Security log: {activity.state.replaceAll("_", " ")}.</p>
        : activity.recent.length === 0 ? <p>No recent audit events reported.</p>
        : <ul>{activity.recent.map((event, index) => <li key={index}>
          {event.event_id === 4688 ? "Process started" : "Process exited"} — {date(new Date(event.occurred_at * 1000).toISOString())}
        </li>)}</ul>}
    </section>;
    if (!inventory) return <><p>No process inventory available. The agent may be older or Windows could not read the snapshot.</p>{reported}{history}</>;
    const names = new Map(inventory.processes.map(process => [process.pid, process.name]));
    return <>
      <p className="muted">This is a point-in-time Windows snapshot, not a process start/exit history.</p>
      {reported}
      {history}
      {inventory.truncated && <p>Snapshot limited to 256 processes.</p>}
      {!inventory.processes.length ? <p>No processes reported.</p> : <div className="table-wrap"><table>
        <thead><tr><th>Executable</th><th>PID</th><th>Started</th><th>Parent</th></tr></thead>
        <tbody>{inventory.processes.map(process => <tr key={process.pid}>
          <td>{process.name}</td><td>{process.pid}</td>
          <td>{process.started_at ? date(process.started_at) : "Unknown"}</td>
          <td>{process.parent_pid ? `${names.get(process.parent_pid)} (${process.parent_pid})` : "Unverified"}</td>
        </tr>)}</tbody>
      </table></div>}
    </>;
  }
  if (category === "software") {
    return <><p className="muted">Machine-wide 32-bit and 64-bit uninstall registry entries. User-specific installations are not collected.</p>
      {isAdmin && <SoftwareChangeDraft endpoint={endpoint} apps={audit.software ?? []} />}
      {reported}
      {audit.software_truncated && <p>Inventory capped at 256 entries or the registry scan limit.</p>}
      {audit.software === null ? <p>Windows uninstall registry could not be read.</p> :
        !audit.software.length ? <p>No registered software found.</p> :
        <div className="table-wrap"><table>
          <thead><tr><th>Application</th><th>Version</th></tr></thead>
          <tbody>{audit.software.map((item) => <tr key={JSON.stringify([item.name, item.version])}>
            <td>{item.name}</td><td>{item.version || "Not registered"}</td>
          </tr>)}</tbody>
        </table></div>}
    </>;
  }
  if (category === "keyboard") {
    return <><p className="muted">Hardware count visible to the agent’s Windows session. Remote Desktop keyboards, keystrokes and typed text are not captured.</p>
      {reported}<dl className="metrics"><div><dt>Keyboard devices visible</dt><dd>{audit.keyboard_devices ?? "Unavailable"}</dd></div></dl></>;
  }
  const definition = auditCategories[category];
  if (!definition) return null;
  return <><p className="muted">{definition.description}</p>
    {category === "installs" && <>
      <h4>Registered software changes</h4>
      <p className="muted">Changes observed between machine-wide inventory samples. An upgrade can appear as an uninstall and an install. Times are when the agent noticed the change.</p>
      {audit.software_changes == null ? <p>No software change baseline reported.</p> : !audit.software_changes.length ?
        <p>No changes observed since monitoring started.</p> : <div className="table-wrap"><table>
          <thead><tr><th>Observed</th><th>Change</th><th>Application</th><th>Version</th></tr></thead>
          <tbody>{[...audit.software_changes].reverse().map(({ action, software, observed_at }, index) =>
            <tr key={index}><td>{new Date(observed_at * 1000).toLocaleString()}</td>
              <td>{action === "installed" ? "Installed" : "Uninstalled"}</td><td>{software.name}</td><td>{software.version || "Not registered"}</td></tr>)}</tbody>
        </table></div>}
    </>}
    {category === "usb" && <dl className="metrics"><div><dt>Present USB device nodes</dt>
      <dd>{audit.usb_device_nodes ?? "Unavailable"}</dd></div></dl>}
    <p>Events counted over the preceding hour, capped at 100 per source.</p>
    {reported}
    <dl className="metrics">{definition.sources.map(([source, label]) => {
      const entry = audit.sources.find((candidate) => candidate.source === source);
      return <div key={source}><dt>{label}</dt><dd>{entry?.state === "available" ?
        (entry.count === 100 ? "100+" : entry.count) : (auditSourceStates[entry?.state ?? ""] ?? "Not reported")}</dd></div>;
    })}</dl>
    {definition.sources.map(([source, label]) => {
      const recent = audit.sources.find((candidate) => candidate.source === source)?.recent;
      return recent?.length ? <div className="table-wrap" key={source}><table>
        <caption>{label} — latest event IDs</caption>
        <thead><tr><th>Observed</th><th>Windows event ID</th></tr></thead>
        <tbody>{recent.map((event, index) => <tr key={index}>
          <td>{new Date(event.occurred_at * 1000).toLocaleString()}</td><td>{event.event_id}</td>
        </tr>)}</tbody>
      </table></div> : null;
    })}
  </>;
}

function RemoteSupport({ hostname }: { hostname: string }) {
  return <details className="remote-support">
    <summary>Remote support</summary>
    <LiveFeedViewer key={hostname} />
    <h3>Screen sharing and remote control</h3>
    <p>Use Windows Quick Assist with the person at <strong>{hostname}</strong>. ESP does not send a request or start a session automatically.</p>
    <ol>
      <li>On your Windows PC, open Quick Assist with <kbd>Ctrl</kbd> + <kbd>Win</kbd> + <kbd>Q</kbd> and choose <strong>Help someone</strong>.</li>
      <li>Send the six-digit code privately to the device user. They open Quick Assist, enter it, and approve screen sharing.</li>
      <li>If control is needed, request it in Quick Assist. The device user must approve control separately.</li>
      <li>The device user can stop control while continuing screen sharing, or leave to end the session.</li>
    </ol>
    <a href="https://support.microsoft.com/en-us/windows/apps/solve-pc-problems-remotely-using-quick-assist"
      target="_blank" rel="noreferrer">Microsoft Quick Assist setup and help</a>
  </details>;
}

function Detail({ token, endpoint, category, onCategory, isAdmin }: { token: string; endpoint: Endpoint; category: Category; onCategory: (category: Category) => void; isAdmin: boolean }) {
  const id = useId();
  let content: ReactNode;
  if (category === "overview") {
    const health = endpoint.machine_health;
    content = <dl className="metrics">
      <div><dt>Last heartbeat</dt><dd>{date(endpoint.last_seen)}</dd></div>
      <div><dt>Agent version</dt><dd>{endpoint.agent_version ?? "Not reported"}</dd></div>
      <div><dt>Logical CPUs</dt><dd>{health?.logical_processors ?? "Not reported"}</dd></div>
      <div><dt>Available memory</dt><dd>{health ? `${(health.memory_available_bytes / 2 ** 30).toFixed(1)} / ${(health.memory_total_bytes / 2 ** 30).toFixed(1)} GiB` : "Not reported"}</dd></div>
      <div><dt>Uptime</dt><dd>{health ? `${Math.floor(health.uptime_seconds / 60).toLocaleString()} min` : "Not reported"}</dd></div>
      <div><dt>Health reported</dt><dd>{date(endpoint.machine_health_reported_at)}</dd></div>
    </dl>;
  } else if (category === "events") {
    const summary = endpoint.event_log_summary;
    const bounded = (count: number) => count === 100 ? "100+" : count;
    content = summary ? <><p className="muted">Five-minute sample of critical and error counts, reported {date(endpoint.event_log_reported_at)}. Individual event messages are not collected.</p>
      <dl className="metrics"><div><dt>System</dt><dd>{bounded(summary.system_critical_errors)}</dd></div>
        <div><dt>Application</dt><dd>{bounded(summary.application_critical_errors)}</dd></div></dl></> : <p>No Windows event summary received.</p>;
    content = <><EventTimeline token={token} endpoint={endpoint} />{content}</>;
  } else if (category === "firewall") {
    const status = endpoint.protection?.firewall;
    content = status ? <>
      <dl className="metrics"><div><dt>Windows Security Center</dt><dd>{protectionHealthLabels[status]}</dd></div>
        <div><dt>Last reported</dt><dd>{date(endpoint.protection_reported_at ?? null)}</dd></div></dl>
      <p className="muted">Manage firewall policy in Windows Security on the endpoint. This view is read-only.</p>
    </> : <p>No Windows firewall status has been reported.</p>;
  } else if (category === "scans") {
    const scan = endpoint.file_scan;
    if (!scan) {
      content = <p>No scheduled file scan has been reported.</p>;
    } else {
      const completed = new Date(scan.completed_at * 1000).toLocaleString();
      content = scan.configuration_error ? <p role="alert">Scan could not start at {completed}. Check the endpoint scan configuration and rule directory.</p> :
        <><p className="muted">Last scheduled run: {completed}. Matches and heuristic signals require review.</p>
          {scan.selection_limited && <p>Scan coverage was partial: a folder, file-count, or time limit was reached, or part of a folder could not be read.</p>}
          <dl className="metrics">
            <div><dt>Files scanned</dt><dd>{scan.scanned} / {scan.targets}</dd></div>
            <div><dt>Failed or skipped</dt><dd>{scan.failed}</dd></div>
            <div><dt>Files matching YARA</dt><dd>{scan.yara_hits}</dd></div>
            <div><dt>Files with filename or format signals</dt><dd>{scan.heuristic_hits}</dd></div>
            <div><dt>YARA sources loaded</dt><dd>{scan.yara_sources_loaded}</dd></div>
            <div><dt>YARA sources with errors</dt><dd>{scan.yara_sources_with_errors}</dd></div>
          </dl>
        </>;
    }
    const antivirus = endpoint.protection?.antivirus;
    if (antivirus) {
      content = <><dl className="metrics">
        <div><dt>Windows antivirus health</dt><dd>{protectionHealthLabels[antivirus]}</dd></div>
        <div><dt>Last reported</dt><dd>{date(endpoint.protection_reported_at ?? null)}</dd></div>
      </dl>{content}</>;
    }
  } else if (category === "detections") {
    content = <NetworkFindings token={token} endpoint={endpoint} />;
  } else if (category === "network" || category === "ssh") {
    content = <Connections key={category} token={token} endpoint={endpoint} ssh={category === "ssh"} />;
  } else {
    content = <>{category === "usb" && <UsbActivityFeed token={token} endpoint={endpoint} />}
      <AuditDetails token={token} category={category} endpoint={endpoint} isAdmin={isAdmin} /></>;
  }
  return <section className="detail panel">
    <header><div><h2>{endpoint.hostname}</h2><small className="identifier">{endpoint.endpoint_id}</small></div><span className={"status " + endpoint.status}>{endpoint.status}</span></header>
    <label className="category-label" htmlFor={id}>Device view</label>
    <select id={id} value={category} onChange={(e) => onCategory(e.target.value as Category)}>
      {navigation.map(({ label, views }) => <optgroup key={label} label={label}>
        {views.map((value) => <option key={value} value={value}>{categories[value]}</option>)}
      </optgroup>)}
    </select>
    <h3>{categories[category]}</h3>
    {content}
    {isAdmin && category === "overview" && <RemoteSupport hostname={endpoint.hostname} />}
  </section>;
}

function Fleet({ token, isAdmin }: { token: string; isAdmin: boolean }) {
  const location = useLocation();
  const filters = new URLSearchParams(location.search);
  const search = filters.get("q") ?? "";
  const status = filters.get("status") ?? "";
  const page = Math.min(maxFleetPage, Math.max(0, Number.parseInt(filters.get("page") ?? "", 10) || 0));
  const { view, deviceId } = useParams();
  const navigate = useNavigate();
  const category: Category = view && Object.hasOwn(categories, view) ? view as Category : "overview";
  const query = new URLSearchParams({ q: search, limit: String(pageSize + 1), offset: String(page * pageSize) });
  if (endpointStatuses.some(([value]) => value === status)) query.set("status", status);
  const result = useResource<Endpoint[]>(token, "/api/v1/endpoints?" + query);
  const items = result?.data;
  const visible = items?.slice(0, pageSize);
  const listed = visible?.find((item) => item.endpoint_id === deviceId);
  const direct = useResource<Endpoint[]>(token, deviceId && !listed
    ? "/api/v1/endpoints?" + new URLSearchParams({ q: deviceId, limit: "1" }) : null);
  const device = deviceId ? listed ?? direct?.data?.find((item) => item.endpoint_id === deviceId) : visible?.[0];
  function searchDevices(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const next = new URLSearchParams();
    const hostname = String(form.get("q") ?? "").trim();
    const availability = String(form.get("status") ?? "");
    if (hostname) next.set("q", hostname);
    if (availability) next.set("status", availability);
    navigate({ pathname: "/endpoints/" + category, search: next.toString() });
  }
  return <div className="fleet">
    <aside className="panel devices">
      <h2>Devices</h2>
      <form key={search + ":" + status} className="search" onSubmit={searchDevices}>
        <label htmlFor="device-search">Find a device</label>
        <input id="device-search" name="q" type="search" maxLength={253} placeholder="Hostname or endpoint ID" defaultValue={search} />
        <label htmlFor="device-status">Availability</label>
        <select id="device-status" name="status" defaultValue={status}>
          <option value="">All statuses</option>
          {endpointStatuses.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
        <button type="submit">Apply filters</button>
      </form>
      {!result && <p role="status">Loading devices…</p>}
      {result?.error && <p role="alert">{result.error}</p>}
      {visible?.length === 0 && <p>No matching devices.</p>}
      <ul className="device-list">{visible?.map((item) => <li key={item.endpoint_id}>
        <button type="button" className="device" aria-pressed={device?.endpoint_id === item.endpoint_id}
          onClick={() => navigate({ pathname: "/endpoints/" + category + "/" + item.endpoint_id, search: location.search })}>
          <span><strong>{item.hostname}</strong><small className="identifier">{item.endpoint_id}</small></span>
          <span className={"status " + item.status}>{item.status}</span>
        </button>
      </li>)}</ul>
      <Pager page={page} onChange={(next) => {
        if (next) filters.set("page", String(next));
        else filters.delete("page");
        navigate({ pathname: "/endpoints/" + category, search: filters.toString() });
      }} hasNext={page < maxFleetPage && (items?.length ?? 0) > pageSize} />
    </aside>
    {device && <Detail key={device.endpoint_id} token={token} endpoint={device} category={category} isAdmin={isAdmin}
      onCategory={(next) => navigate({ pathname: "/endpoints/" + next + "/" + device.endpoint_id, search: location.search })} />}
    {deviceId && !device && <p role={direct?.error ? "alert" : "status"}>
      {direct?.error || (direct?.data ? "Endpoint not found." : "Loading endpoint…")}
    </p>}
  </div>;
}

const endpointStatuses = [
  ["online", "Online"], ["offline", "Offline"], ["never seen", "Never reported"], ["revoked", "Revoked"],
] as const;

const metrics = [
  ["enrolled", "Enrolled"], ["online", "Online"], ["offline", "Offline"],
  ["never_seen", "Never reported"], ["revoked", "Revoked"],
] as const;

function Overview({ token }: { token: string }) {
  const summary = useResource<Record<typeof metrics[number][0], number>>(token, "/api/v1/fleet/overview");
  const inventory = useResource<Endpoint[]>(token, "/api/v1/endpoints?limit=8");
  const totals = summary?.data;
  const colors = ["#147f74", "#d18c38", "#8a97ac", "#ac526c"];
  let position = 0;
  const segments = totals?.enrolled ? metrics.slice(1).map(([key], index) => {
    const start = position;
    position += totals[key] / totals.enrolled * 100;
    return `${colors[index]} ${start}% ${position}%`;
  }).join(", ") : null;
  return <section className="overview">
    <header className="section-heading"><div><h1>Fleet overview</h1>
      <p>Endpoint status and investigation shortcuts.</p></div>
      <Link className="primary-link" to="/endpoints">Browse devices</Link>
    </header>
    {summary?.error && <p role="alert">{summary.error}</p>}
    <dl className="fleet-stats" aria-busy={!summary}>{metrics.map(([key, label]) => <div className="panel stat-card" key={key}>
      <dt><Link to={key === "enrolled" ? "/endpoints" : "/endpoints?" + new URLSearchParams({ status: key === "never_seen" ? "never seen" : key })}>{label}</Link></dt><dd>{totals?.[key].toLocaleString() ?? "—"}</dd>
    </div>)}</dl>
    <div className="overview-grid">
      <section className="panel availability"><h2>Endpoint availability</h2>
        <p className="muted">Online means a heartbeat in the last three minutes.</p>
        <div className="availability-body">
          <div className="fleet-ring" aria-hidden="true" style={{ background: segments ? `conic-gradient(${segments})` : undefined }}>
            <div><strong>{totals?.enrolled.toLocaleString() ?? "—"}</strong><small>Endpoints</small></div>
          </div>
          <dl className="availability-legend">{metrics.slice(1).map(([key, label], index) => <div key={key}>
            <dt><span style={{ background: colors[index] }} />{label}</dt><dd>{totals?.[key].toLocaleString() ?? "—"}</dd>
          </div>)}</dl>
        </div>
      </section>
      <section className="panel investigation-shortcuts"><h2>Investigate</h2>
        <Link to="/endpoints/events">Windows event timeline <span aria-hidden="true">→</span></Link>
        <Link to="/endpoints/network">Network connections <span aria-hidden="true">→</span></Link>
        <Link to="/endpoints/usb">USB activity <span aria-hidden="true">→</span></Link>
        <Link to="/endpoints/scans">File scan results <span aria-hidden="true">→</span></Link>
      </section>
    </div>
    <section className="panel">
      <header className="section-heading"><h2>Recently enrolled devices</h2><Link to="/endpoints">View all devices</Link></header>
      {!inventory ? <p role="status">Loading devices…</p> : inventory.error ? <p role="alert">{inventory.error}</p> :
        !inventory.data?.length ? <p>No devices enrolled.</p> : <div className="table-wrap"><table>
          <thead><tr><th>Device</th><th>Status</th><th>Last heartbeat</th></tr></thead>
          <tbody>{inventory.data.map((device) => <tr key={device.endpoint_id}>
            <td><Link to={`/endpoints/overview/${device.endpoint_id}`}>{device.hostname}</Link></td>
            <td><span className={`status ${device.status}`}>{device.status}</span></td>
            <td>{date(device.last_seen)}</td>
          </tr>)}</tbody>
        </table></div>}
    </section>
  </section>;
}

function Sidebar({ admin }: { admin: string }) {
  const location = useLocation();
  const [, , view, deviceId] = location.pathname.split("/");
  const currentView = view || "overview";
  return <nav className="panel module-nav" aria-label="Management console">
    <NavLink end to="/">Fleet overview</NavLink>
    {navigation.map(({ label, views }) => <div className="nav-group" key={label}>
      <h2>{label}</h2>
      <ul>{views.map((item) => <li key={item}>
        <Link aria-current={location.pathname.startsWith("/endpoints") && currentView === item ? "page" : undefined}
          to={`/endpoints/${item}${deviceId ? `/${deviceId}` : ""}`}>
          {item === "overview" ? "Devices" : categories[item]}
        </Link>
      </li>)}</ul>
    </div>)}
    <div className="nav-group"><h2>Administration</h2>
      <Link to="/admin/enrollment">{admin ? "Enroll a device" : "Admin sign in"}</Link>
    </div>
  </nav>;
}

function Inventory({ admin }: { admin: string }) {
  const [viewer, setViewer] = useState<{ token: string; revision: number } | null>(null);
  const access = admin ? { token: admin, revision: 0 } : viewer;
  return <main className="console-shell">
    <header className="console-top"><Link to="/" className="console-brand"><span>ESP</span> Endpoint Console</Link>
      <Link to="/admin/enrollment">{admin ? "Administration" : "Admin sign in"}</Link></header>
    {!admin && <TokenForm onSubmit={(token) => setViewer((previous) => ({ token, revision: (previous?.revision ?? 0) + 1 }))}
      onClear={() => setViewer(null)} />}
    {access && <div className="workspace">
      <Sidebar admin={admin} />
      <Routes key={access.revision}>
        <Route index element={<Overview token={access.token} />} />
        <Route path="endpoints/:view?/:deviceId?" element={<Fleet token={access.token} isAdmin={Boolean(admin)} />} />
        <Route path="*" element={<p>Page not found. <Link to="/">Return to overview</Link>.</p>} />
      </Routes>
    </div>}
  </main>;
}

function CentralScanSchedule({ admin }: { admin: string }) {
  const route = "/api/v1/admin/scan-schedule";
  const schedule = useResource<{ interval_minutes: number | null }>(admin, route);
  const [interval, setIntervalMinutes] = useState("");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  async function save(event: FormEvent) {
    event.preventDefault();
    if (saving || apiOrigin === null) return;
    setSaving(true);
    setMessage("");
    try {
      const response = await fetch(apiOrigin + route, {
        method: "POST", redirect: "error",
        headers: { Authorization: "Bearer " + admin, "Content-Type": "application/json" },
        body: JSON.stringify({ interval_minutes: Number(interval) }),
      });
      if (!response.ok) throw new Error();
      setMessage(`Saved: every ${interval} minutes. Updated agents receive it on heartbeat.`);
      setIntervalMinutes("");
    } catch {
      setMessage("Could not save the schedule.");
    } finally {
      setSaving(false);
    }
  }
  return <section className="panel">
    <h2>Central scan schedule</h2>
    {!schedule ? <p>Loading schedule…</p> : !schedule.data ? <p>Schedule unavailable. Check server configuration or sign in again.</p> : <>
      <p>{schedule.data.interval_minutes === null ? "Using endpoint-local schedules." : `Central interval: ${schedule.data.interval_minutes} minutes.`}</p>
      <p className="muted">Applies to this organization. Files, folders, and rules remain configured on each device.</p>
      <form className="token-controls" onSubmit={save}>
        <label htmlFor="scan-interval">Interval in minutes</label>
        <input id="scan-interval" type="number" min={5} max={10080} step={1} required
          value={interval} onChange={(event) => setIntervalMinutes(event.target.value)} />
        <button disabled={saving}>{saving ? "Saving…" : "Save schedule"}</button>
      </form>
    </>}
    {message && <p role="status">{message}</p>}
  </section>;
}

function NetworkTelemetryPolicy() {
  const [credential, setCredential] = useState("");
  const [policy, setPolicy] = useState<{ revision: number; network_enabled: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  async function request(update: boolean) {
    if (busy || apiOrigin === null || !credential.trim() || (update && !policy)) return;
    setBusy(true);
    setMessage("");
    try {
      const headers = { Authorization: "Bearer " + credential.trim(), "Content-Type": "application/json" };
      const response = await fetch(apiOrigin + "/api/v1/admin/telemetry-policy", {
        method: update ? "PUT" : "GET", headers, redirect: "error", cache: "no-store",
        body: update && policy ? JSON.stringify({
          expected_revision: policy.revision, network_enabled: !policy.network_enabled,
        }) : undefined,
      });
      if (!response.ok) {
        setPolicy(null);
        setMessage(response.status === 409 ? "The policy changed. Load it again before editing."
          : response.status === 404 ? "Policy administration is not enabled on the server."
          : response.status === 401 ? "Policy administrator credential rejected."
          : "Could not complete the policy request.");
        return;
      }
      setPolicy(await response.json());
      if (update) setMessage("Policy saved. Updated agents receive it on heartbeat.");
    } catch {
      setMessage("Could not reach the management API.");
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel">
    <h2>Network telemetry policy</h2>
    <p className="muted">Organization-wide. Pausing socket telemetry does not stop heartbeats or Windows audit reporting.</p>
    <form onSubmit={(event) => { event.preventDefault(); void request(false); }}>
      <label htmlFor="policy-credential">Policy administrator credential</label>
      <div className="token-controls">
        <input id="policy-credential" type="password" autoComplete="off" required value={credential}
          disabled={busy} onChange={(event) => { setCredential(event.target.value); setPolicy(null); setMessage(""); }} />
        <button disabled={busy || !credential.trim()}>Load policy</button>
      </div>
    </form>
    {policy && <p className="token-controls">
      <span>Desired state: <strong>{policy.network_enabled ? "Enabled" : "Paused"}</strong></span>
      <button type="button" className="secondary" disabled={busy} onClick={() => void request(true)}>
        {policy.network_enabled ? "Pause network telemetry" : "Resume network telemetry"}
      </button>
    </p>}
    {message && <p role="status">{message}</p>}
  </section>;
}

function EnrollmentAdmin({ admin, onAdmin }: { admin: string; onAdmin: (value: string) => void }) {
  const [credential, setCredential] = useState("");
  const [link, setLink] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function generate(event: FormEvent) {
    event.preventDefault();
    const supplied = admin || credential.trim();
    if (apiOrigin === null || !supplied || busy) return;
    setBusy(true);
    setLink("");
    setNotice("");
    try {
      const response = await fetch(`${apiOrigin}/api/v1/admin/${admin ? "seed-links" : "session"}`, {
        method: admin ? "POST" : "GET", headers: { Authorization: `Bearer ${supplied}` }, cache: "no-store",
      });
      if (response.status === 404) { setNotice("Enrollment administration is not configured on the server."); return; }
      if (response.status === 401) { onAdmin(""); setNotice("Enrollment admin credential rejected."); return; }
      if (!response.ok) { setNotice("Could not generate a seed link. Try again later."); return; }
      if (!admin) {
        onAdmin(supplied);
        setCredential("");
        setNotice("Signed in. You can now view inventory or generate a device seed link.");
        return;
      }
      const result = await response.json();
      setLink(result.link);
      setNotice("Single use. Expires in 15 minutes. Share privately with the device operator.");
    } catch { setNotice("Could not reach the management API."); }
    finally { setBusy(false); }
  }

  async function copyLink() {
    try { await navigator.clipboard.writeText(link); setNotice("Seed link copied. Share it privately."); }
    catch { setNotice("Clipboard access unavailable. Select the link and copy it manually."); }
  }

  return <main>
    <header className="masthead"><Link to="/">Endpoint inventory</Link><h1>Enrollment admin</h1></header>
    <form className="token-form" onSubmit={generate}>
      {!admin && <label htmlFor="enrollment-credential">Enrollment admin credential</label>}
      <div className="token-controls">
        {!admin && <input id="enrollment-credential" type="password" autoComplete="off" spellCheck={false}
          value={credential} onChange={(event) => setCredential(event.target.value)} required />}
        <button disabled={busy || !(admin || credential.trim()) || apiOrigin === null}>
          {admin ? (busy ? "Generating…" : "Generate seed link") : (busy ? "Signing in…" : "Sign in")}
        </button>
        {admin && <button type="button" className="secondary" disabled={busy}
          onClick={() => { onAdmin(""); setLink(""); setNotice("Signed out."); }}>Sign out</button>}
      </div>
    </form>
    {link && <section className="panel">
      <label htmlFor="new-seed">Windows device seed link</label>
      <div className="token-controls">
        <input id="new-seed" value={link} readOnly spellCheck={false} onFocus={(event) => event.target.select()} />
        <button type="button" onClick={() => void copyLink()}>Copy link</button>
        <button type="button" className="secondary" onClick={() => { setLink(""); setNotice(""); }}>Hide link</button>
      </div>
    </section>}
    {notice && <p role="status">{notice}</p>}
    {admin && <div className="overview"><CentralScanSchedule admin={admin} /><NetworkTelemetryPolicy /></div>}
  </main>;
}

const adminStorageKey = `esp.admin.session:${apiOrigin ?? "unconfigured"}`;

function Console() {
  const [admin, setAdmin] = useState(() => {
    try { return sessionStorage.getItem(adminStorageKey) ?? ""; }
    catch { return ""; }
  });
  function updateAdmin(value: string) {
    setAdmin(value);
    try {
      if (value) sessionStorage.setItem(adminStorageKey, value);
      else sessionStorage.removeItem(adminStorageKey);
    } catch { /* The in-memory session still works when storage is disabled. */ }
  }
  return <Routes>
    <Route path="/support/share" element={<LiveFeedShare />} />
    <Route path="/admin/enrollment" element={<EnrollmentAdmin admin={admin} onAdmin={updateAdmin} />} />
    <Route path="/*" element={<Inventory admin={admin} />} />
  </Routes>;
}

const root = document.getElementById("root");
if (root) createRoot(root).render(<HashRouter><Console /></HashRouter>);
