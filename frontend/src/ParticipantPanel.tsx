import { useEffect, useState } from "react";

type AgentStatus = { registered: boolean; name: string; observations: number; device_id: string; monitoring_enabled: boolean; cloud: string };
const AGENT = "http://127.0.0.1:8765";
const headers = { "Content-Type": "application/json", "X-Research-Agent": "1" };

export function ParticipantPanel() {
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [name, setName] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  async function refresh() {
    try { const r = await fetch(`${AGENT}/status`); if (!r.ok) throw new Error(); setStatus(await r.json()); }
    catch { setStatus(null); setMessage("Local research agent is not running."); }
  }
  useEffect(() => { void refresh(); const t = window.setInterval(() => void refresh(), 5000); return () => window.clearInterval(t); }, []);
  async function setConsent(enabled: boolean) {
    if (enabled && !window.confirm("I agree to share privacy-filtered metadata about completed top-level website navigations. This includes website hostnames, generalized URL path patterns and HTTP status codes. Page content, passwords, cookies, query strings and form values are not collected. I can pause monitoring at any time. Continue?")) return;
    setBusy(true);
    try {
      const r = await fetch(`${AGENT}/consent`, { method:"POST", headers, body:JSON.stringify({enabled}) });
      const data = await r.json(); if (!r.ok) throw new Error(data.error || "Could not update consent");
      setMessage(enabled ? "Monitoring enabled." : "Monitoring paused."); await refresh();
    } catch (e) { setMessage(e instanceof Error ? e.message : "Consent update failed"); }
    finally { setBusy(false); }
  }
  async function enroll() {
    setBusy(true);
    try {
      const r = await fetch(`${AGENT}/enroll`, { method:"POST", headers, body:JSON.stringify({name}) });
      const data = await r.json(); if (!r.ok) throw new Error(data.error || "Registration failed");
      setMessage(`Registered as ${data.name}. Monitoring remains off until you opt in.`); setName(""); await refresh();
    } catch (e) { setMessage(e instanceof Error ? e.message : "Registration failed"); }
    finally { setBusy(false); }
  }
  return <section className="target-card" style={{marginTop:20}}>
    <div className="target-heading"><div><div className="section-kicker">FEDERATED RESEARCH</div><h2>Participant connection</h2>
      <p>Opt-in collection of completed top-level navigation metadata. No page bodies, credentials, cookies, query strings or form values.</p></div>
      <div className="scan-mode">{status?.monitoring_enabled ? "MONITORING" : status?.registered ? "PAUSED" : "NOT REGISTERED"}</div></div>
    {!status?.registered && <div className="target-row">
      <input className="target-input" value={name} onChange={e=>setName(e.target.value)} placeholder="Participant display name" maxLength={60}/>
      <button className="primary-button" onClick={()=>void enroll()} disabled={!name.trim() || busy}>JOIN RESEARCH</button>
    </div>}
    <div className="configuration-row">
      <span>Local observations: <b>{status?.observations ?? 0}</b></span>
      {status?.registered && <span>Participant: <b>{status.name}</b></span>}
      {status?.registered && <label style={{display:"flex",alignItems:"center",gap:8}}>
        <input type="checkbox" checked={status.monitoring_enabled} disabled={busy} onChange={e=>void setConsent(e.target.checked)}/>
        {status.monitoring_enabled ? "Pause passive monitoring" : "Enable passive monitoring"}
      </label>}
      {message && <span>{message}</span>}
    </div>
  </section>;
}
