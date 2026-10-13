"use client";
import * as React from "react";
import Link from "next/link";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowUpRight, Check, RefreshCw, Save } from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Badge, Button, Callout, Checkbox, Field, Input, Loading, Modal, PageHeader } from "@/components/ui";

/** One Connectors page for every integration: configure CrowdStrike, Splunk, ServiceNow, Tenable and the rest
 *  over MCP or API, from branded cards. Credentials are entered here and never shown back. */

type Method = "MCP" | "API" | "Webhook";
type FieldDef = { name: string; label: string; type?: "text" | "password" | "number" | "select" | "checkbox"; hint?: string; placeholder?: string; options?: [string, string][] };
type Connector = {
  key: string; name: string; vendor: string; category: string; color: string; logo: string; methods: Method[]; blurb: string;
  link?: { href: string; label: string }; fields?: FieldDef[];
  load?: () => Promise<any>;           // current values (secrets reported as *_set booleans)
  save?: (v: any) => Promise<any>;
  test?: () => Promise<any>;
  custom?: "seceon";                    // connectors with a non-form config body
};

const CATEGORIES = ["Endpoint / EDR", "SIEM & logging", "ITSM / CMDB", "Vulnerability", "Network / NDR", "Threat intel", "Patch & compliance"];

const CONNECTORS: Connector[] = [
  {
    key: "crowdstrike", name: "Falcon", vendor: "CrowdStrike", category: "Endpoint / EDR", color: "#FC0000", logo: "/logos/crowdstrike.svg", methods: ["API"],
    blurb: "The EDR source of truth: hosts, detections, Spotlight vulnerabilities, prevention policies and sensor builds.",
    fields: [
      { name: "client_id", label: "API client ID" },
      { name: "client_secret", label: "API client secret", type: "password" },
      { name: "base_url", label: "Cloud region", type: "select", options: [["us-1", "US-1"], ["us-2", "US-2"], ["eu-1", "EU-1"], ["us-gov-1", "US-GOV-1"], ["us-gov-2", "US-GOV-2"]] },
      { name: "member_cid", label: "Member CID (MSSP, optional)" },
    ],
    load: () => api("/api/connection"), save: (v) => api("/api/connection", { method: "PUT", body: v }), test: () => api("/api/connection/test", { method: "POST", body: {} }),
  },
  {
    key: "falcon_mcp", name: "Falcon MCP", vendor: "CrowdStrike", category: "Endpoint / EDR", color: "#FC0000", logo: "/logos/crowdstrike.svg", methods: ["MCP"],
    blurb: "The console as an MCP client to falcon-mcp: hosts, detections, Spotlight, NG-SIEM, intel and IOCs as tools. Read-only by default.",
    link: { href: "/falcon-mcp/", label: "Open Falcon MCP" },
    fields: [
      { name: "mode", label: "Mode", type: "select", options: [["managed", "Managed (run locally)"], ["external", "External server"], ["off", "Off"]] },
      { name: "url", label: "Server URL (external mode)", placeholder: "http://127.0.0.1:8781/mcp" },
      { name: "api_key", label: "API key (external mode)", type: "password" },
      { name: "read_only", label: "Read-only (block write tools)", type: "checkbox" },
    ],
    load: () => api("/api/mcp/status"), save: (v) => api("/api/mcp/config", { method: "PUT", body: v }),
  },
  {
    key: "splunk", name: "", vendor: "Splunk", category: "SIEM & logging", color: "#65A637", logo: "/logos/splunk.svg", methods: ["API"],
    blurb: "SIEM logging coverage per host and LOB, ES notables, indexes, forwarders and license usage. Read-only REST.",
    link: { href: "/splunk/", label: "Open Splunk section" },
    fields: [
      { name: "url", label: "Splunk REST URL", placeholder: "https://splunk-sh.example.com:8089" },
      { name: "token", label: "Authentication token", type: "password" },
      { name: "index", label: "Index filter", placeholder: "* or index=wineventlog OR index=linux" },
      { name: "days", label: "Look back (days)", type: "number" },
      { name: "verify", label: "Verify the TLS certificate", type: "checkbox" },
    ],
    load: () => api("/api/splunk/config"), save: (v) => api("/api/splunk/config", { method: "PUT", body: v }), test: () => api("/api/splunk/test", { method: "POST" }),
  },
  {
    key: "splunk_mcp", name: "MCP Server", vendor: "Splunk", category: "SIEM & logging", color: "#65A637", logo: "/logos/splunk.svg", methods: ["MCP"],
    blurb: "The console as an MCP client to the Splunk MCP Server app (Splunkbase 7931), bearer-token auth. Needs Splunk 9.2+.",
    link: { href: "/splunk-mcp/", label: "Open Splunk MCP" },
    fields: [
      { name: "mode", label: "Mode", type: "select", options: [["external", "External (in Splunk)"], ["off", "Off"]] },
      { name: "url", label: "Splunk MCP URL", placeholder: "https://splunk-sh.example.com:8089" },
      { name: "token", label: "User bearer token", type: "password", hint: "Settings → Tokens, or the app's /services/mcp_token" },
      { name: "read_only", label: "Read-only (block write tools)", type: "checkbox" },
      { name: "verify_ssl", label: "Verify the TLS certificate", type: "checkbox" },
    ],
    load: () => api("/api/splunk-mcp/status"), save: (v) => api("/api/splunk-mcp/config", { method: "PUT", body: v }), test: () => api("/api/splunk-mcp/test", { method: "POST" }),
  },
  {
    key: "servicenow", name: "CMDB", vendor: "ServiceNow", category: "ITSM / CMDB", color: "#62D84E", logo: "/logos/servicenow.svg", methods: ["API"],
    blurb: "Pull CI records from the CMDB into the LOB inventories on a schedule; each record shows ServiceNow as its source.",
    fields: [
      { name: "url", label: "Instance URL", placeholder: "https://<instance>.service-now.com" },
      { name: "table", label: "CMDB table", placeholder: "cmdb_ci_server" },
      { name: "user", label: "Integration user" },
      { name: "token", label: "Password / OAuth token", type: "password" },
    ],
    load: async () => (await api<any>("/api/connectors/overview")).servicenow, save: (v) => api("/api/connectors/servicenow", { method: "PUT", body: v }),
    test: () => api("/api/connectors/servicenow/test", { method: "POST" }),
  },
  {
    key: "tenable", name: "", vendor: "Tenable", category: "Vulnerability", color: "#17B0A7", logo: "/logos/tenable.svg", methods: ["API"],
    blurb: "Tenable.io / Tenable.sc vulnerability findings and scan coverage, joined to assets by IP and hostname.",
    fields: [
      { name: "url", label: "Tenable URL", placeholder: "https://cloud.tenable.com or https://tsc.example.com" },
      { name: "access_key", label: "Access key", type: "password" },
      { name: "secret_key", label: "Secret key", type: "password" },
      { name: "verify_ssl", label: "Verify the TLS certificate", type: "checkbox" },
    ],
    load: async () => (await api<any>("/api/connectors/overview")).tenable, save: (v) => api("/api/connectors/tenable", { method: "PUT", body: v }),
    test: () => api("/api/connectors/tenable/test", { method: "POST" }),
  },
  {
    key: "satellite", name: "Satellite", vendor: "Red Hat", category: "Patch & compliance", color: "#EE0000", logo: "/logos/redhat.svg", methods: ["API"],
    blurb: "Red Hat Satellite errata, installable fixes and MBSS / OpenSCAP compliance per host. Read-only basic auth.",
    fields: [
      { name: "url", label: "Satellite URL", placeholder: "https://satellite.example.com" },
      { name: "user", label: "User" },
      { name: "token", label: "Password / personal access token", type: "password" },
      { name: "verify", label: "Verify the TLS certificate", type: "checkbox" },
    ],
    load: () => api("/api/satellite/config"), save: (v) => api("/api/satellite/config", { method: "PUT", body: v }), test: () => api("/api/satellite/test", { method: "POST" }),
  },
  {
    key: "virustotal", name: "", vendor: "VirusTotal", category: "Threat intel", color: "#4A4AF4", logo: "/logos/virustotal.svg", methods: ["API"],
    blurb: "Reputation and detections for public IPs on Asset 360 and the IOC check. A free API key is enough.",
    fields: [{ name: "virustotal_key", label: "API key", type: "password", hint: "free VirusTotal account → API key" }],
    load: async () => { const r = await api<any>("/api/intel/config"); return { virustotal_key_set: r.virustotal_key_set }; },
    save: (v) => api("/api/intel/config", { method: "PUT", body: v }),
  },
  {
    key: "seceon", name: "aiXDR / OTM", vendor: "Seceon", category: "Network / NDR", color: "#2DB3A0", logo: "/logos/seceon.svg", methods: ["Webhook"],
    blurb: "Network detections per IP under Recent detections. Point Seceon's webhook at this console, or upload an export.",
    custom: "seceon",
  },
];

const STATUS: Record<string, (ov: any) => { tone: any; label: string }> = {
  crowdstrike: (o) => o.demo ? { tone: "good", label: "Sample data" } : o.crowdstrike?.connected ? { tone: "good", label: "Connected" } : { tone: "warn", label: "Not configured" },
  falcon_mcp: (o) => o.falcon_mcp?.connected ? { tone: "good", label: "Connected" } : o.falcon_mcp?.mode === "off" ? { tone: "neutral", label: "Off" } : { tone: "warn", label: "Not connected" },
  splunk: (o) => o.demo ? { tone: "good", label: "Sample data" } : o.splunk?.connected ? { tone: "good", label: "Configured" } : { tone: "warn", label: "Not connected" },
  splunk_mcp: (o) => o.splunk_mcp?.connected ? { tone: "good", label: "Connected" } : o.splunk_mcp?.mode === "off" ? { tone: "neutral", label: "Off" } : { tone: "warn", label: "Not connected" },
  servicenow: (o) => o.servicenow?.configured ? { tone: "good", label: "Configured" } : { tone: "neutral", label: "Not configured" },
  tenable: (o) => o.tenable?.configured ? { tone: "good", label: "Configured" } : { tone: "neutral", label: "Not configured" },
  satellite: (o) => o.satellite?.configured ? { tone: "good", label: "Configured" } : { tone: "neutral", label: "Not configured" },
  virustotal: (o) => o.demo ? { tone: "good", label: "Sample data" } : o.virustotal?.connected ? { tone: "good", label: "Key saved" } : { tone: "neutral", label: "No key" },
  seceon: (o) => o.seceon?.configured ? { tone: "good", label: "Webhook ready" } : { tone: "neutral", label: "Not configured" },
};

const METHOD_TONE: Record<Method, string> = { MCP: "bg-[#7c5cff]/15 text-[#a78bfa]", API: "bg-accent-soft text-accent-fg", Webhook: "bg-[#2DB3A0]/15 text-[#2DB3A0]" };

export default function Connectors() {
  const { data: ov } = useQuery({ queryKey: ["connectors-overview"], queryFn: () => api<any>("/api/connectors/overview"), refetchInterval: 20_000 });
  const [open, setOpen] = React.useState<Connector | null>(null);
  if (!ov) return <Loading />;
  const connected = CONNECTORS.filter((c) => ["Connected", "Configured", "Sample data", "Key saved", "Webhook ready"].includes(STATUS[c.key](ov).label)).length;
  return (
    <div>
      <PageHeader title="Connectors"
        sub={`One place to connect every source the console joins — over MCP or API. ${connected} of ${CONNECTORS.length} configured. Credentials are entered here and never shown back.`} />
      {CATEGORIES.map((cat) => {
        const items = CONNECTORS.filter((c) => c.category === cat);
        if (!items.length) return null;
        return (
          <section key={cat} className="mb-7">
            <h2 className="mb-3 text-[12px] font-semibold uppercase tracking-wider text-muted">{cat}</h2>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              {items.map((c) => <ConnectorCard key={c.key} c={c} ov={ov} onConfigure={() => setOpen(c)} />)}
            </div>
          </section>
        );
      })}
      {open && (open.custom === "seceon"
        ? <SeceonModal onClose={() => setOpen(null)} />
        : <ConfigModal c={open} onClose={() => setOpen(null)} />)}
    </div>
  );
}

function ConnectorCard({ c, ov, onConfigure }: { c: Connector; ov: any; onConfigure: () => void }) {
  const st = STATUS[c.key](ov);
  const ok = ["good"].includes(st.tone);
  return (
    <div className="group flex flex-col rounded-xl border border-border bg-surface p-5 transition-colors hover:border-border-strong">
      <div className="flex items-start gap-3">
        <span className="grid size-11 shrink-0 place-items-center rounded-xl ring-1 ring-inset ring-border" style={{ backgroundColor: c.color + "14" }}>
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src={c.logo} alt={`${c.vendor} logo`} className="size-6" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <div className="truncate text-[15px] font-semibold leading-tight">{c.vendor}{c.name && <span className="text-fg-2"> {c.name}</span>}</div>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            {c.methods.map((m) => <span key={m} className={cn("rounded px-1.5 py-0.5 text-[10.5px] font-semibold uppercase tracking-wide", METHOD_TONE[m])}>{m}</span>)}
          </div>
        </div>
        <Badge tone={st.tone} className="shrink-0">{ok && <Check className="mr-0.5 size-3" />}{st.label}</Badge>
      </div>
      <p className="mt-3 flex-1 text-[12.5px] leading-relaxed text-fg-2">{c.blurb}</p>
      <div className="mt-4 flex items-center gap-2">
        <Button size="sm" onClick={onConfigure}>Configure</Button>
        {c.link && <Link href={c.link.href}><Button size="sm" variant="ghost">{c.link.label} <ArrowUpRight className="size-3.5" /></Button></Link>}
      </div>
    </div>
  );
}

function ConfigModal({ c, onClose }: { c: Connector; onClose: () => void }) {
  const qc = useQueryClient();
  const [vals, setVals] = React.useState<any>(null);
  const [cur, setCur] = React.useState<any>({});
  const [busy, setBusy] = React.useState(false);
  const [test, setTest] = React.useState<any>(null);
  React.useEffect(() => { (async () => {
    try { const d = c.load ? await c.load() : {}; setCur(d || {}); setVals(initVals(c.fields || [], d || {})); }
    catch { setCur({}); setVals(initVals(c.fields || [], {})); }
  })(); }, [c]);
  const save = async (thenTest?: boolean) => {
    setBusy(true);
    try {
      const body = buildBody(c.fields || [], vals);
      await c.save?.(body);
      toast.success(`${c.vendor} ${c.name} saved`);
      setVals(initVals(c.fields || [], { ...cur, ...clearedSecrets(c.fields || []) }));  // blank secrets after save
      qc.invalidateQueries({ queryKey: ["connectors-overview"] });
      if (thenTest && c.test) { const r = await c.test(); setTest(r); r.ok ? toast.success(r.detail) : toast.error(r.detail); }
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} wide
      title={<span className="flex items-center gap-2">{/* eslint-disable-next-line @next/next/no-img-element */}<img src={c.logo} alt="" className="size-5" />{c.vendor}{c.name ? " " + c.name : ""}</span>}>
      <p className="text-[12.5px] text-fg-2">{c.blurb}</p>
      <div className="mt-1 flex gap-1.5">{c.methods.map((m) => <span key={m} className={cn("rounded px-1.5 py-0.5 text-[10.5px] font-semibold uppercase", METHOD_TONE[m])}>{m}</span>)}</div>
      {!vals ? <div className="py-6"><Loading /></div> : (
        <div className="my-4 grid gap-3 md:grid-cols-2">
          {(c.fields || []).map((f) => <FieldInput key={f.name} f={f} vals={vals} setVals={setVals} cur={cur} />)}
        </div>
      )}
      <div className="flex items-center gap-2">
        <Button onClick={() => save(false)} disabled={busy || !vals}><Save /> Save</Button>
        {c.test && <Button variant="ghost" onClick={() => save(true)} disabled={busy || !vals}><RefreshCw /> Save & test</Button>}
        {c.link && <Link href={c.link.href}><Button variant="ghost">Open full page <ArrowUpRight className="size-3.5" /></Button></Link>}
      </div>
      {test && <Callout tone={test.ok ? "good" : "crit"} className="mt-3">{test.detail}</Callout>}
    </Modal>
  );
}

function FieldInput({ f, vals, setVals, cur }: { f: FieldDef; vals: any; setVals: (v: any) => void; cur: any }) {
  const set = (v: any) => setVals({ ...vals, [f.name]: v });
  const secretSaved = f.type === "password" && (cur[`${f.name}_set`] || !!cur[f.name] || cur.configured
    || cur.token_set || cur.external_key_set || cur.access_key_set || cur.secret_key_set || cur.virustotal_key_set);
  if (f.type === "checkbox")
    return <div className="flex items-end pb-1"><Checkbox checked={!!vals[f.name]} onChange={set} label={f.label} /></div>;
  if (f.type === "select")
    return <Field label={f.label} hint={f.hint}>
      <select value={vals[f.name] ?? ""} onChange={(e) => set(e.target.value)} className="h-9 w-full rounded-lg border border-border-strong bg-surface px-2.5 text-[13px]">
        {(f.options || []).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select></Field>;
  return <Field label={f.label} hint={f.type === "password" && secretSaved ? "saved — leave blank to keep it" : f.hint}>
    <Input type={f.type === "password" ? "password" : f.type === "number" ? "number" : "text"} value={vals[f.name] ?? ""}
      autoComplete={f.type === "password" ? "new-password" : undefined}
      placeholder={f.type === "password" && secretSaved ? "••••••••" : f.placeholder}
      onChange={(e) => set(e.target.value)} /></Field>;
}

function SeceonModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { data: cfg } = useQuery({ queryKey: ["seceon-config"], queryFn: () => api<any>("/api/seceon/config") });
  const [tok, setTok] = React.useState<string | null>(null);
  const url = typeof window !== "undefined" && cfg ? `${window.location.origin}${cfg.path}` : cfg?.path || "";
  const gen = async () => { const r = await api<any>("/api/seceon/token", { method: "POST" }); setTok(r.token); qc.invalidateQueries({ queryKey: ["seceon-config"] }); qc.invalidateQueries({ queryKey: ["connectors-overview"] }); };
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} wide title={<span className="flex items-center gap-2">{/* eslint-disable-next-line @next/next/no-img-element */}<img src="/logos/seceon.svg" alt="" className="size-5" />Seceon aiXDR / OTM</span>}>
      <p className="text-[12.5px] text-fg-2">Seceon sends alert notifications by syslog, email or webhook. Point its webhook at this console, or upload an export in the Upload center.</p>
      {!cfg ? <div className="py-6"><Loading /></div> : (
        <div className="my-4 grid gap-3">
          <Field label="Webhook URL (POST, JSON: one alert or a list)"><Input readOnly value={url} onFocus={(e) => e.target.select()} /></Field>
          <Field label="Header X-Webhook-Token" hint={cfg.token_set && !tok ? "a token is set — generate a new one to rotate it" : undefined}>
            <div className="flex gap-2">
              <Input readOnly value={tok || (cfg.token_set ? "•••••••• (hidden)" : "")} placeholder="not set" onFocus={(e) => e.target.select()} />
              <Button size="sm" onClick={gen}>{cfg.token_set ? "Rotate" : "Generate"}</Button>
            </div>
          </Field>
          {tok && <Callout tone="warn">Copy the token now and paste it into Seceon's webhook settings — it is not shown again.</Callout>}
        </div>
      )}
    </Modal>
  );
}

function initVals(fields: FieldDef[], d: any) {
  const v: any = {};
  for (const f of fields) {
    if (f.type === "checkbox") v[f.name] = d[f.name] ?? (f.name.includes("verify") || f.name === "read_only");
    else if (f.type === "password") v[f.name] = "";
    else v[f.name] = d[f.name] ?? "";
  }
  return v;
}
function buildBody(fields: FieldDef[], vals: any) {
  const b: any = {};
  for (const f of fields) {
    if (f.type === "password") { if (vals[f.name]) b[f.name] = vals[f.name]; }   // only send a secret when typed
    else if (f.type === "number") b[f.name] = Number(vals[f.name]);
    else b[f.name] = vals[f.name];
  }
  return b;
}
function clearedSecrets(fields: FieldDef[]) {
  const c: any = {};
  for (const f of fields) if (f.type === "password") c[`${f.name}_set`] = true;
  return c;
}
