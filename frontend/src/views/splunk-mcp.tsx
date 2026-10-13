"use client";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Database, Play, RefreshCw, Save } from "lucide-react";
import { api } from "@/lib/api";
import { fmtDt } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Callout, Card, Checkbox, Field, Input, Loading, Modal, PageHeader, SearchInput, Tabs } from "@/components/ui";
import { SimpleTable } from "@/components/data-table";

/** The console as an MCP client to the Splunk MCP Server app (Splunkbase 7931). External only, bearer-token auth. */
export default function SplunkMcp() {
  const qc = useQueryClient();
  const { data: st, refetch } = useQuery({ queryKey: ["smcp-status"], queryFn: () => api<any>("/api/splunk-mcp/status"), refetchInterval: 20_000 });
  const [tab, setTab] = React.useState("tools");
  if (!st) return <Loading />;
  const connected = st.connected;
  return (
    <div>
      <PageHeader title="Splunk MCP Server"
        sub="The console connects as an MCP client to your Splunk MCP Server app (Splunkbase 7931). It authenticates with a Splunk user bearer token, lists the tools the app exposes, runs them read-only by default, and records every call. The token is entered here and never shown back." />
      <ConnectionCard st={st} onSaved={() => { refetch(); qc.invalidateQueries({ queryKey: ["smcp-tools"] }); }} />
      {st.mode === "external" && <FetchCard st={st} onChange={() => refetch()} />}
      <div className="mt-5">
        <Tabs value={tab} onChange={setTab} tabs={[{ id: "tools", label: "Tools" }, { id: "audit", label: "Audit log" }]} />
        {tab === "tools" && (connected ? <ToolsTab /> : <Callout className="mt-4">Connect to the Splunk MCP Server above to list and run its tools.</Callout>)}
        {tab === "audit" && <HistoryTab />}
      </div>
    </div>
  );
}

function ConnectionCard({ st, onSaved }: { st: any; onSaved: () => void }) {
  const [f, setF] = React.useState<any>(null);
  const [busy, setBusy] = React.useState(false);
  const [test, setTest] = React.useState<any>(null);
  React.useEffect(() => { if (st && !f) setF({ mode: st.mode, url: st.url, token: "", read_only: st.read_only, verify_ssl: st.verify_ssl }); }, [st, f]);
  if (!f) return null;
  const on = f.mode === "external";
  const save = async (thenConnect?: boolean) => {
    setBusy(true);
    try {
      await api("/api/splunk-mcp/config", { method: "PUT", body: f });
      setF({ ...f, token: "" });
      if (thenConnect && on) { const r = await api<any>("/api/splunk-mcp/test", { method: "POST" }); setTest(r); r.ok ? toast.success(r.detail) : toast.error(r.detail); }
      else toast.success("Splunk MCP settings saved");
      onSaved();
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  const tone = st.connected ? "good" : st.error ? "crit" : on ? "warn" : "neutral";
  const status = st.connected ? `Connected · ${st.counts?.tools ?? 0} tools` : st.error ? "Error" : on ? "Not connected" : "Off";
  return (
    <Card>
      <div className="flex items-center gap-2 px-4 pt-4">
        <Database className="size-4" /><span className="text-[14px] font-semibold">Connection</span>
        <Badge tone={tone as any} className="ml-auto">{status}</Badge>
        {st.server && <span className="text-[12px] text-muted">{st.server.name} {st.server.version}</span>}
      </div>
      <div className="grid gap-3 px-4 py-3 md:grid-cols-2 xl:grid-cols-4">
        <Field label="Enable">
          <div className="inline-flex rounded-lg border border-border-strong bg-surface p-0.5">
            {(["external", "off"] as const).map((m) => (
              <button key={m} onClick={() => setF({ ...f, mode: m })}
                className={cn("rounded-md px-3 py-1.5 text-[12.5px] font-medium", f.mode === m ? "bg-accent-soft text-accent-fg" : "text-fg-2")}>
                {m === "external" ? "On (external)" : "Off"}</button>
            ))}
          </div>
        </Field>
        <Field label="Splunk MCP Server URL" hint="the search head (…:8089) or the full …/services/mcp endpoint">
          <Input value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://splunk-sh.example.com:8089" disabled={!on} /></Field>
        <Field label="User bearer token" hint={st.token_set ? "saved — leave blank to keep it" : "Settings → Tokens, or the app's /services/mcp_token"}>
          <Input type="password" value={f.token} onChange={(e) => setF({ ...f, token: e.target.value })} autoComplete="new-password" placeholder={st.token_set ? "••••••••" : ""} disabled={!on} /></Field>
        <div className="flex flex-col justify-end gap-2">
          <Checkbox checked={f.read_only} onChange={(v: boolean) => setF({ ...f, read_only: v })} label="Read-only (block write tools)" />
          <Checkbox checked={f.verify_ssl} onChange={(v: boolean) => setF({ ...f, verify_ssl: v })} label="Verify the TLS certificate" />
        </div>
      </div>
      <div className="flex items-center gap-2 px-4 pb-3">
        <Button size="sm" onClick={() => save(false)} disabled={busy}><Save /> Save</Button>
        <Button size="sm" variant="ghost" onClick={() => save(true)} disabled={busy || !on}><RefreshCw /> Save & connect</Button>
        {!f.read_only && on && <span className="text-[12px] text-warn-fg">Write tools are allowed — each still needs explicit confirmation.</span>}
      </div>
      {(test || st.error) && <div className={cn("border-t border-border px-4 py-2 text-[12.5px]", (test?.ok) ? "text-good-fg" : "text-crit-fg")}>{test?.detail || st.error}</div>}
      <div className="border-t border-border px-4 py-2.5 text-[11.5px] text-muted">
        Point this at any MCP server for Splunk, over streamable HTTP with a bearer token: the official Splunk MCP Server app (Splunkbase 7931, needs Splunk <b>9.2+</b>),
        or a standalone server such as <b>deslicer/mcp-for-splunk</b> that wraps Splunk's REST API and so works with <b>older Splunk (7.x / 8.x)</b> too. A read-only
        user token is enough for the alert and telemetry searches below.
      </div>
    </Card>
  );
}

function FetchCard({ st, onChange }: { st: any; onChange: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = React.useState<any>({ fetch_alerts: st.fetch_alerts, fetch_telemetry: st.fetch_telemetry, alert_index: st.alert_index });
  const [busy, setBusy] = React.useState(false);
  const save = async (patch: any) => {
    const next = { ...f, ...patch }; setF(next);
    try { await api("/api/splunk-mcp/config", { method: "PUT", body: patch }); qc.invalidateQueries({ queryKey: ["smcp-status"] }); onChange(); } catch (e: any) { toast.error(e.message); }
  };
  const fetchNow = async () => {
    setBusy(true);
    try { const r = await api<any>("/api/splunk-mcp/collect", { method: "POST" }); r.ok ? toast.success(`Pulled ${r.fetched} alert(s), stored ${r.stored}`) : toast.error(r.detail || "Fetch failed"); qc.invalidateQueries({ queryKey: ["smcp-status"] }); qc.invalidateQueries({ queryKey: ["smcp-runs"] }); onChange(); }
    catch (e: any) { toast.error(e.message); } finally { setBusy(false); }
  };
  return (
    <Card className="mt-4">
      <div className="flex items-center gap-2 px-4 pt-4"><Database className="size-4" /><span className="text-[14px] font-semibold">What to fetch from Splunk</span>
        <span className="ml-auto text-[11.5px] text-muted">window: last {st.window_hours || 24}h (fixed) · last sync {st.last_alert_sync ? fmtDt(st.last_alert_sync) : "never"}</span>
      </div>
      <div className="grid gap-3 px-4 py-3 md:grid-cols-3">
        <div className="rounded-lg border border-border p-3">
          <Checkbox checked={!!f.fetch_alerts} onChange={(v: boolean) => save({ fetch_alerts: v })} label="Alerts (ES notables)" />
          <p className="mt-1 text-[11.5px] text-fg-2">Pulls <code className="text-[11px]">index={f.alert_index || "notable"}</code> for the last 24h, once at connect then every 24h. Shown in Asset 360 detections.</p>
          <div className="mt-2 flex items-center gap-2">
            <Input value={f.alert_index ?? ""} onChange={(e) => setF({ ...f, alert_index: e.target.value })} onBlur={() => save({ alert_index: f.alert_index })} placeholder="notable" className="h-7 w-28 text-[12px]" />
            <Button size="sm" variant="ghost" onClick={fetchNow} disabled={busy || !f.fetch_alerts}><RefreshCw /> Fetch now</Button>
          </div>
        </div>
        <div className="rounded-lg border border-border p-3">
          <Checkbox checked={!!f.fetch_telemetry} onChange={(v: boolean) => save({ fetch_telemetry: v })} label="Host telemetry check" />
          <p className="mt-1 text-[11.5px] text-fg-2">On-demand when you open a host in Asset 360: does this host send logs to Splunk in the last 24h? Yes / No.</p>
        </div>
        <div className="rounded-lg border border-border p-3">
          <div className="text-[12.5px] font-medium">Cadence</div>
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-[11.5px] text-fg-2">
            <li>Alerts: 1 pull at connect, then every 24h (delta)</li>
            <li>Telemetry: live, per Asset 360 host view</li>
            <li>Every call is in the <b>Audit log</b> tab</li>
          </ul>
        </div>
      </div>
    </Card>
  );
}

function ToolsTab() {
  const { data, isLoading } = useQuery({ queryKey: ["smcp-tools"], queryFn: () => api<any>("/api/splunk-mcp/tools") });
  const [q, setQ] = React.useState("");
  const [run, setRun] = React.useState<any>(null);
  if (isLoading) return <Loading />;
  const rows = (data?.rows || []).filter((t: any) => !q || (t.name + t.description).toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="mt-4 space-y-3">
      <div className="flex items-center gap-3">
        <SearchInput value={q} onChange={setQ} placeholder="Filter tools…" />
        <span className="text-[12.5px] text-muted">{rows.length} tools · {(data?.rows || []).filter((t: any) => !t.read_only).length} write</span>
      </div>
      <SimpleTable rows={rows} maxHeight="calc(100vh - 360px)" empty="No tools" onRowClick={(t: any) => setRun(t)} columns={[
        { key: "name", label: "Tool", render: (t: any) => <span className="font-mono text-[12.5px]">{t.name}</span> },
        { key: "summary", label: "What it does", wrap: true, render: (t: any) => <span className="text-fg-2">{t.summary}</span> },
        { key: "read_only", label: "Mode", render: (t: any) => <Badge tone={t.read_only ? "good" : "warn"}>{t.read_only ? "Read-only" : "Write"}</Badge> },
        { key: "run", label: "", render: () => <Button size="sm" variant="ghost"><Play /> Run</Button> },
      ]} />
      {run && <RunModal tool={run} onClose={() => setRun(null)} />}
    </div>
  );
}

function RunModal({ tool, onClose }: { tool: any; onClose: () => void }) {
  const props = tool.schema?.properties || {};
  const required: string[] = tool.schema?.required || [];
  const [args, setArgs] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState(false);
  const [res, setRes] = React.useState<any>(null);
  const go = async (confirm?: boolean) => {
    setBusy(true);
    try {
      const r = await api<any>("/api/splunk-mcp/call", { method: "POST", body: { tool: tool.name, arguments: coerce(args, props), confirm } });
      setRes(r); r.ok ? toast.success(`${tool.name} · ${r.seconds}s`) : toast.error(r.error || "Failed");
    } catch (e: any) {
      if (/confirm to run/i.test(e.message)) { if (confirm === undefined) return go(true); }
      toast.error(e.message);
    } finally { setBusy(false); }
  };
  return (
    <Modal open onOpenChange={(o) => !o && onClose()} wide title={<span className="font-mono text-[14px]">{tool.name}</span>}>
      <p className="text-[12.5px] text-fg-2">{tool.description}</p>
      {!tool.read_only && <Callout tone="warn" className="my-3">This tool can change Splunk. It runs only if the connector is not read-only, and each run is confirmed.</Callout>}
      <div className="my-3 grid gap-3 md:grid-cols-2">
        {Object.keys(props).length === 0 && <div className="text-[12.5px] text-muted">This tool takes no arguments.</div>}
        {Object.entries(props).map(([name, s]: any) => (
          <Field key={name} label={<span>{name}{required.includes(name) && <span className="text-crit-fg"> *</span>}</span> as any}
            hint={s.description?.slice(0, 90)}>
            <Input value={args[name] ?? (s.default != null ? String(s.default) : "")} placeholder={s.type === "array" ? "comma,separated" : s.type}
              onChange={(e) => setArgs({ ...args, [name]: e.target.value })} /></Field>
        ))}
      </div>
      <div className="flex gap-2"><Button onClick={() => go()} disabled={busy}><Play /> Run</Button>
        <Button variant="ghost" onClick={onClose}>Close</Button></div>
      {res && <Result res={res} />}
    </Modal>
  );
}

function Result({ res }: { res: any }) {
  return (
    <div className="mt-4 rounded-lg border border-border bg-surface-2 p-3">
      <div className="mb-2 flex items-center gap-2 text-[12.5px]">
        <Badge tone={res.ok ? "good" : "crit"}>{res.ok ? "OK" : "Error"}</Badge>
        <span className="text-muted">{res.seconds}s · {res.size.toLocaleString()} bytes</span>
      </div>
      {res.error && <div className="mb-2 text-[12.5px] text-crit-fg">{res.error}</div>}
      <pre className="max-h-[50vh] overflow-auto whitespace-pre-wrap break-words text-[11.5px] scroll-thin">{res.data != null ? JSON.stringify(res.data, null, 2) : res.text}</pre>
    </div>
  );
}

function HistoryTab() {
  const { data } = useQuery({ queryKey: ["smcp-runs"], queryFn: () => api<any>("/api/splunk-mcp/runs"), refetchInterval: 15_000 });
  const [open, setOpen] = React.useState<number | null>(null);
  const { data: one } = useQuery({ queryKey: ["smcp-run", open], queryFn: () => api<any>(`/api/splunk-mcp/runs/${open}`), enabled: open != null });
  const spl = (a: any) => a?.query || a?.search || a?.spl || a?.search_query || "";
  return (
    <div className="mt-4 space-y-3">
      <Callout>Every call this console makes to Splunk — scheduled alert pulls, Asset 360 telemetry checks, and tools you run — is recorded here with its SPL, who ran it, timing and result size.</Callout>
      <SimpleTable rows={data?.rows || []} maxHeight="calc(100vh - 380px)" empty="No calls yet" onRowClick={(r: any) => setOpen(r.id)} columns={[
        { key: "at", label: "When", render: (r: any) => fmtDt(r.at) },
        { key: "tool", label: "Tool", render: (r: any) => <span className="font-mono text-[12.5px]">{r.tool}</span> },
        { key: "spl", label: "SPL / arguments", wrap: true, render: (r: any) => <span className="font-mono text-[11px] text-fg-2">{spl(r.args) || JSON.stringify(r.args)}</span> },
        { key: "user", label: "By", render: (r: any) => <Badge tone="neutral">{r.user || "–"}</Badge> },
        { key: "ok", label: "Result", render: (r: any) => <Badge tone={r.ok ? "good" : "crit"}>{r.ok ? "OK" : "Error"}</Badge> },
        { key: "seconds", label: "Time", render: (r: any) => `${r.seconds}s` },
        { key: "size", label: "Size", render: (r: any) => r.size?.toLocaleString() },
      ]} />
      {open != null && <Modal open onOpenChange={(o) => !o && setOpen(null)} wide title={<span className="font-mono text-[14px]">{one?.tool}</span>}>
        {!one ? <Loading /> : <>
          <div className="mb-2 text-[12.5px] text-muted">{fmtDt(one.at)} · {one.ok ? "OK" : "Error"} · {one.seconds}s</div>
          <div className="mb-2 text-[12px]">Arguments: <code className="text-[11.5px]">{JSON.stringify(one.args)}</code></div>
          {one.error && <div className="mb-2 text-[12.5px] text-crit-fg">{one.error}</div>}
          <pre className="max-h-[55vh] overflow-auto whitespace-pre-wrap break-words text-[11.5px] scroll-thin">{one.data != null ? JSON.stringify(one.data, null, 2) : one.text}</pre>
        </>}
      </Modal>}
    </div>
  );
}

function coerce(args: Record<string, string>, props: any) {
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(args)) {
    if (v === "" || v == null) continue;
    const t = props[k]?.type;
    if (t === "integer") out[k] = parseInt(v, 10);
    else if (t === "number") out[k] = parseFloat(v);
    else if (t === "boolean") out[k] = v === "true" || v === "1";
    else if (t === "array") out[k] = v.split(",").map((x) => x.trim()).filter(Boolean);
    else out[k] = v;
  }
  return out;
}
