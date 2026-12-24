import { invoke } from "@tauri-apps/api/core";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";

type AgentStatus = { service: string; processId: number | null };

function App() {
  const [result, setResult] = useState<AgentStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [checked, setChecked] = useState<Date | null>(null);

  useEffect(() => {
    let active = true;
    const poll = async () => {
      try {
        const next = await invoke<AgentStatus>("local_agent_status");
        if (!active) return;
        setResult(next);
        setError(null);
        setChecked(new Date());
      } catch (failure) {
        if (!active) return;
        setResult(null);
        setError(typeof failure === "string" ? failure : "Could not query the local Windows service.");
      }
    };
    void poll();
    const timer = window.setInterval(poll, 10_000);
    return () => { active = false; window.clearInterval(timer); };
  }, [refresh]);

  return <main>
    <header><h1>ESP Endpoint</h1><button onClick={() => setRefresh((count) => count + 1)}>Refresh</button></header>
    <section aria-labelledby="service-heading">
      <h2 id="service-heading">Local Windows service</h2>
      <p role="status" className={result?.service === "Running" ? "running" : "state"}>
        {result?.service ?? (error ? "Status unavailable" : "Checking…")}
      </p>
      {error && <p role="alert">{error}</p>}
      {result && <dl>
        {result.processId !== null && <div><dt>Process ID</dt><dd>{result.processId}</dd></div>}
        <div><dt>Last checked</dt><dd>{checked?.toLocaleTimeString()}</dd></div>
      </dl>}
      <p className="muted">This view works offline. A running service does not confirm enrollment or delivery to the management server.</p>
    </section>
  </main>;
}

createRoot(document.getElementById("root")!).render(<App />);
