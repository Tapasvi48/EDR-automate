"use client";
import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { ArrowLeft, ArrowRight, CheckCheck, Download, FileSpreadsheet, MoreHorizontal, RotateCcw, ShieldCheck, ShieldOff, Undo2, Upload } from "lucide-react";
import { api, apiUpload, downloadExcel } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { cn } from "@/lib/utils";
import { fmtN, fmtRel } from "@/lib/format";
import { Badge, Button, Card, Chip, Empty, Field, FilterSelect, Kpi, KpiGrid, Menu, Modal, PageHeader, SearchInput, Select, Tabs, useConfirm } from "@/components/ui";
import { DataTable, type Column } from "@/components/data-table";
import { EdrBadge, Mono, OsCell } from "@/components/badges";

type Action = "mark" | "accept" | "reset";
type Target = { rows: any[][] } | { keys: any[][] } | { filter: Record<string, string> };
const FILTER_KEYS = ["lob", "msp", "domain", "node_type", "os", "status", "suggested", "missing", "q"];
const yn = (v?: string | null) => (v === "Yes" ? "Feasible" : v === "No" ? "Not feasible" : "To be decided");
const decideApi = (body: any) => api<any>("/api/feasibility/combos/decide", { method: "POST", body });

/** Dashed outline = only a suggestion; a solid badge = a decision. */
function Suggested({ v, remark }: { v?: string; remark?: string }) {
  const cls = v === "Yes" ? "border-good text-good-fg" : v === "No" ? "border-crit text-crit-fg" : "border-warn text-warn-fg";
  return (
    <div className="min-w-[170px]">
      <span className={`inline-flex whitespace-nowrap rounded-full border border-dashed px-2 text-[11px] font-semibold leading-[18px] ${cls}`}>{yn(v)}</span>
      {remark && <span className="mt-0.5 block text-[11.5px] text-fg-2">{remark}</span>}
    </div>
  );
}
function NodeVerdict({ v, state, title }: { v?: string; state?: string; title?: string }) {
  if (state === "decided") return <Badge tone={v === "Yes" ? "good" : v === "No" ? "crit" : "warn"} title={title}>{yn(v)}</Badge>;
  return <span title={title} className="inline-flex whitespace-nowrap rounded-full border border-dashed border-warn px-2 text-[11px] font-semibold leading-[18px] text-warn-fg">Suggested: {v === "Yes" ? "Yes" : v === "No" ? "No" : "?"}</span>;
}
const StatusBadge = ({ s }: { s?: string }) => s === "decided" ? <Badge tone="violet">Decided</Badge>
  : s === "partly" ? <span className="inline-flex whitespace-nowrap rounded-full border border-violet bg-violet-soft/50 px-2 text-[11px] font-semibold leading-[18px] text-violet-fg">Partly decided</span>
  : <span className="inline-flex whitespace-nowrap rounded-full border border-dashed border-warn px-2 text-[11px] font-semibold leading-[18px] text-warn-fg">Pending</span>;
/** An empty MSP / domain / node type: its own row, shown plainly so it can be found and decided. */
const NotSet = ({ what }: { what: string }) => <span className="inline-flex whitespace-nowrap rounded border border-dashed border-border-strong px-1.5 text-[11px] italic leading-[18px] text-muted">no {what}</span>;
const dim = (v: string, what: string) => v || <NotSet what={what} />;

function RemarkBox({ onChange }: { onChange: (v: string) => void }) {
  return <Field label="Remark (optional)" className="mt-3"><input className="h-8.5 rounded-lg border border-border-strong bg-surface px-2.5 text-[13px]" placeholder="e.g. OT segment, vendor-managed appliance…" onChange={(e) => onChange(e.target.value)} /></Field>;
}

/** EDR feasibility: Decide (rows of LOB + MSP + Domain + Node Type; click one to decide it) and Inventory gaps. */
export default function Feasibility() {
  const qc = useQueryClient();
  const [state, set, replaceAll] = useUrlState();
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const tab = state.tab === "gaps" ? "gaps" : "decide";
  const { data: gaps } = useQuery({ queryKey: ["feasibility-gaps"], queryFn: () => api<any>("/api/feasibility/gaps") });
  const { data: meta } = useQuery({ queryKey: ["feasibility-lobs"], queryFn: () => api<any>("/api/feasibility/combos", { params: { size: "1" } }) });

  const refreshAfterChange = React.useCallback(() => {
    qc.invalidateQueries({ predicate: (x) => String(x.queryKey[0]).includes("feasib") });
    qc.invalidateQueries({ predicate: (x) => !String(x.queryKey[0]).includes("feasib"), refetchType: "none" });
  }, [qc]);

  const upload = async (f: File) => {
    const fd = new FormData();
    fd.append("file", f);
    setBusy(true);
    try {
      const r = await apiUpload<any>("/api/feasibility/sheet", fd, () => {});
      toast.success(`Sheet applied · ${fmtN(r.pairs_stored)} Node Type + OS rows decided (of ${fmtN(r.pairs)}), ${fmtN(r.lob_no)} LOB and ${fmtN(r.domain_no)} domain set not feasible`);
      refreshAfterChange();
    } catch (e: any) { toast.error(e.message); } finally { setBusy(false); if (fileRef.current) fileRef.current.value = ""; }
  };
  const gapTotal = (gaps?.gaps || []).reduce((a: number, g: any) => a + (g.id === "decision_differs" ? 0 : g.nodes), 0);

  if (state.row) return <DecideScreen id={state.row} onBack={() => set({ row: undefined })} onChanged={refreshAfterChange} />;
  return (
    <div>
      <PageHeader title="EDR feasibility"
        sub="Decide per LOB + MSP + Domain + Node Type: click a row to see its OS versions with the console's suggestion and mark them feasible or not. Inventory gaps compares what each LOB's inventory claims with CrowdStrike and the decisions made here."
        actions={<>
          <Button onClick={() => downloadExcel("/api/sensor-support/export")} title="Every OS with its last sensor version, plus the N / N-1 / N-2 sensor builds"><Download /> OS vs sensor</Button>
          <Button onClick={() => setSheetOpen(true)}><FileSpreadsheet /> Feasibility sheet</Button>
          <Button variant="primary" onClick={() => fileRef.current?.click()} disabled={busy}><Upload /> Upload sheet</Button>
          <input ref={fileRef} type="file" accept=".xlsx,.xlsm" className="hidden" onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
        </>} />
      <SheetDialog open={sheetOpen} onOpenChange={setSheetOpen} lobs={(meta?.facets?.lob || []).map((o: any) => ({ id: o.value, name: o.label }))} />
      <Tabs value={tab} onChange={(t) => replaceAll(t === "gaps" ? { tab: "gaps" } : {})}
        tabs={[{ id: "decide", label: "Decide feasibility", count: meta?.totals?.pending_rows }, { id: "gaps", label: "Inventory gaps", count: gaps ? gapTotal : undefined }]} />
      {tab === "decide" ? <DecideList state={state} set={set} replaceAll={replaceAll} onChanged={refreshAfterChange} />
        : <GapsView state={state} set={set} replaceAll={replaceAll} gaps={gaps} lobs={meta?.facets?.lob || []} />}
    </div>
  );
}

/* ================================================================ list of rows */
function DecideList({ state, set, replaceAll, onChanged }: { state: Record<string, string>; set: any; replaceAll: (o: Record<string, string>) => void; onChanged: () => void }) {
  const confirm = useConfirm();
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const [allMatch, setAllMatch] = React.useState<{ filter: Record<string, string>; total: number } | null>(null);
  const [meta, setMeta] = React.useState<any>(null);
  const filterKey = FILTER_KEYS.map((k) => state[k] || "").join("~");
  React.useEffect(() => { setSel(new Set()); setAllMatch(null); }, [filterKey]);
  const facets = meta?.facets || {};
  const opts = (k: string) => ((facets[k] || []) as any[]).map((o) => ({ value: o.value, label: `${o.label} (${fmtN(o.rows)})` }));
  const totals = meta?.totals;
  const filterNow = Object.fromEntries(FILTER_KEYS.filter((k) => state[k]).map((k) => [k, state[k]]));

  /** Many rows at once: dry run -> confirmation with what changes -> apply. */
  const run = async (action: Action, target: Target, what: string, feasible?: "Yes" | "No") => {
    const body = { action, feasible, ...target };
    let dry: any;
    try { dry = await decideApi({ ...body, dry_run: true }); } catch (e: any) { toast.error(e.message); return; }
    let remark = "";
    const verb = action === "mark" ? (feasible === "Yes" ? "Mark feasible" : "Mark not feasible") : action === "accept" ? "Accept suggestion" : "Reset to pending";
    const ok = await confirm({
      title: `${verb}: ${what}`,
      ok: `${verb} (${fmtN(dry.nodes_changed)} node${dry.nodes_changed === 1 ? "" : "s"})`,
      danger: action === "reset" || feasible === "No",
      body: (
        <div>
          <p>In scope: <b>{fmtN(dry.rows)}</b> row{dry.rows === 1 ? "" : "s"}, <b>{fmtN(dry.combos)}</b> OS version{dry.combos === 1 ? "" : "s"}, <b>{fmtN(dry.nodes)}</b> node{dry.nodes === 1 ? "" : "s"}.</p>
          <p className="mt-1">Will change: <b>{fmtN(dry.combos_changed)}</b> OS decision{dry.combos_changed === 1 ? "" : "s"} and the verdict of <b>{fmtN(dry.nodes_changed)}</b> node{dry.nodes_changed === 1 ? "" : "s"}.</p>
          <p className="mt-2 text-[12px] text-muted">
            {action === "accept" ? "Each pending OS version with a Feasible / Not feasible suggestion takes its own suggestion."
              : action === "reset" ? "The decisions are removed: these OS versions are pending again. Single-node decisions stay."
              : "Every OS version in scope takes this decision; its nodes follow, except nodes with their own decision."}
          </p>
          {action !== "reset" && <RemarkBox onChange={(v) => (remark = v)} />}
        </div>
      ),
    });
    if (!ok) return;
    try {
      const r = await decideApi({ ...body, remark: remark || undefined });
      toast.success(`${verb}: ${fmtN(r.combos_changed)} OS decisions, ${fmtN(r.nodes_changed)} nodes changed`);
      setSel(new Set()); setAllMatch(null);
      onChanged();
    } catch (e: any) { toast.error(e.message); }
  };
  const target = (): [Target, string] => allMatch
    ? [{ filter: allMatch.filter }, `all ${fmtN(allMatch.total)} matching rows`]
    : [{ rows: [...sel].map((s) => JSON.parse(s)) }, `${fmtN(sel.size)} selected row${sel.size === 1 ? "" : "s"}`];
  const bulk = (a: Action, f?: "Yes" | "No") => { const [t, w] = target(); run(a, t, w, f); };
  const rowName = (r: any) => [r.lob, r.msp || "no MSP", r.domain || "no domain", r.node_type || "no node type"].join(" / ");
  const open = (r: any) => set({ row: r.id }, { resetPage: false });

  const cols: Column[] = [
    { key: "lob", label: "LOB", render: (r) => <b>{r.lob}</b> },
    { key: "msp", label: "MSP", render: (r) => dim(r.msp, "MSP") },
    { key: "domain", label: "Domain", render: (r) => dim(r.domain, "domain") },
    { key: "node_type", label: "Node type", render: (r) => dim(r.node_type, "node type") },
    { key: "os", label: "OS versions", sort: false, render: (r) => (
      <span className="block max-w-[240px] truncate text-[12.5px]" title={r.os_list.join("\n")}>
        {r.os_list.slice(0, 3).join(", ")}{r.os_list.length > 3 && <span className="text-muted"> (+{r.os_list.length - 3})</span>}
      </span>
    ) },
    { key: "nodes", label: "Nodes", num: true, render: (r) => <span className="tabular">{fmtN(r.nodes)}</span> },
    { key: "installed", label: "EDR installed", num: true, render: (r) => <span className={r.installed ? "tabular text-good-fg" : "tabular text-muted"}>{fmtN(r.installed)}</span> },
    { key: "suggested", label: "Suggested", sort: false, render: (r) => (
      <span className="flex flex-wrap gap-1">{(r.suggested_set as string[]).map((s) => <Suggested key={s} v={s} />)}</span>
    ) },
    { key: "feasible", label: "Feasible", num: true, render: (r) => <span className={r.feasible ? "tabular font-medium text-good-fg" : "tabular text-muted"}>{fmtN(r.feasible)}</span> },
    { key: "not_feasible", label: "Not feasible", num: true, render: (r) => <span className={r.not_feasible ? "tabular font-medium text-crit-fg" : "tabular text-muted"}>{fmtN(r.not_feasible)}{r.to_be_decided > 0 && <span className="block text-[11px] font-normal text-warn-fg">{fmtN(r.to_be_decided)} to decide</span>}</span> },
    { key: "status", label: "Status", render: (r) => (
      <span className="inline-flex flex-col gap-0.5">
        <StatusBadge s={r.status} />
        {r.status !== "decided" && <span className="text-[11px] text-muted">{r.pending_combos} of {r.combos} OS pending</span>}
        {r.overrides > 0 && <span className="text-[11px] text-violet-fg" title="Nodes with their own decision">+{r.overrides} node decision{r.overrides === 1 ? "" : "s"}</span>}
      </span>
    ) },
    { key: "remark", label: "Why", sort: false, wrap: true, hidden: true, render: (r) => <span className="block min-w-[220px] text-[12px] text-fg-2">{r.remark}</span> },
    { key: "decided", label: "Decided", wrap: true, render: (r) => r.set_at ? (
      <span className="block min-w-[140px] text-[12px]">{r.decision_remark && <span className="block">{r.decision_remark}</span>}<span className="text-muted" title={r.set_at}>{fmtRel(r.set_at)}{r.set_by ? ` · ${r.set_by}` : ""}</span></span>
    ) : <span className="text-muted">–</span> },
    { key: "act", label: "", sort: false, render: (r) => {
      const t: Target = { rows: [r.keys] };
      return (
        <span className="inline-flex items-center gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" onClick={() => open(r)}>Decide <ArrowRight /></Button>
          <Menu width={250} trigger={<Button size="icon" variant="ghost" aria-label="Quick decision"><MoreHorizontal /></Button>} items={[
            { label: "Mark all feasible", hint: `${r.combos} OS`, icon: <ShieldCheck />, onSelect: () => run("mark", t, rowName(r), "Yes") },
            { label: "Mark all not feasible", hint: `${r.combos} OS`, icon: <ShieldOff />, onSelect: () => run("mark", t, rowName(r), "No") },
            ...(r.pending_combos > 0 ? [{ label: "Accept suggestions", hint: "each OS its own", icon: <CheckCheck />, onSelect: () => run("accept", t, rowName(r)) }] : []),
            ...(r.status !== "pending" ? [{ label: "Reset to pending", icon: <RotateCcw />, danger: true, onSelect: () => run("reset", t, rowName(r)) }] : []),
          ]} />
        </span>
      );
    } },
  ];
  const nSel = allMatch ? allMatch.total : sel.size;
  const pct = meta?.summary?.nodes ? Math.round((1000 * meta.summary.decided) / meta.summary.nodes) / 10 : 0;

  return (
    <div>
      <KpiGrid className="mb-4 grid-cols-[repeat(auto-fill,minmax(165px,1fr))]">
        <Kpi label="Rows" value={totals?.rows ?? "–"} tone="info" foot={meta ? `${fmtN(totals.combos)} OS versions · ${fmtN(meta.summary.nodes)} nodes` : undefined} active={!Object.keys(filterNow).length} onClick={() => replaceAll({})} />
        <Kpi label="Pending rows" value={totals?.pending_rows ?? "–"} tone="warn" foot={meta ? `${fmtN(meta.summary.pending)} nodes on a suggestion` : undefined} active={state.status === "pending"} onClick={() => replaceAll({ status: "pending" })} />
        <Kpi label="Partly decided" value={totals?.partly_rows ?? "–"} tone="serious" active={state.status === "partly"} onClick={() => replaceAll({ status: "partly" })} />
        <Kpi label="Decided rows" value={totals?.decided_rows ?? "–"} tone="good" active={state.status === "decided"} onClick={() => replaceAll({ status: "decided" })} />
        <Kpi label="No node type / domain" value={totals ? (totals.missing_rows ?? "–") : "–"} tone="neutral" foot="rows with an empty column" active={state.missing === "node_type|domain"} onClick={() => replaceAll({ missing: "node_type|domain" })} />
        <Kpi label="Nodes decided" value={meta ? `${pct}%` : "–"} tone="violet" foot={meta ? `${fmtN(meta.summary.decided)} of ${fmtN(meta.summary.nodes)} (incl. EDR installed)` : undefined} />
      </KpiGrid>

      {nSel > 0 && (
        <div className="sticky top-0 z-10 mb-2 flex flex-wrap items-center gap-1.5 rounded-xl border border-accent/40 bg-accent-soft px-3 py-2 text-[12.5px] shadow-card">
          <b>{allMatch ? `All ${fmtN(allMatch.total)} matching rows` : `${fmtN(sel.size)} rows selected`}</b><span className="text-muted">→</span>
          <Button size="sm" onClick={() => bulk("mark", "Yes")}><ShieldCheck /> Mark feasible</Button>
          <Button size="sm" onClick={() => bulk("mark", "No")}><ShieldOff /> Mark not feasible</Button>
          <Button size="sm" onClick={() => bulk("accept")}><CheckCheck /> Accept suggestions</Button>
          <Button size="sm" variant="ghost" onClick={() => bulk("reset")}><RotateCcw /> Reset to pending</Button>
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => { setSel(new Set()); setAllMatch(null); }}>Clear selection</Button>
        </div>
      )}
      <DataTable endpoint="/api/feasibility/combos" exportPath="/api/feasibility/combos/export" columns={cols} state={state} setState={set} omit={["tab", "row"]}
        storageKey="feasibility-rows-2" noun="rows" rowKey={(r: any) => r.id} onReset={() => replaceAll({})} onData={setMeta} onRowClick={open}
        selected={sel} onSelectedChange={(s) => { setAllMatch(null); setSel(s); }} selectedCount={allMatch ? allMatch.total : undefined}
        onSelectAllMatching={(filter, total) => { setSel(new Set()); setAllMatch({ filter: Object.fromEntries(Object.entries(filter).filter(([k]) => FILTER_KEYS.includes(k))), total }); }}
        emptyText={<Empty>No rows match these filters</Empty>}
        filters={
          <div className="flex w-full flex-wrap items-center gap-2">
            <SearchInput className="w-[220px] max-w-full" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Search rows, OS, remarks…" />
            <FilterSelect label="LOB" value={state.lob} onChange={(v) => set({ lob: v })} any="All" options={opts("lob")} />
            <FilterSelect label="MSP" value={state.msp} onChange={(v) => set({ msp: v })} any="All" options={opts("msp")} />
            <FilterSelect label="Domain" value={state.domain} onChange={(v) => set({ domain: v })} any="All" options={opts("domain")} />
            <FilterSelect label="Node type" value={state.node_type} onChange={(v) => set({ node_type: v })} any="All" options={opts("node_type")} />
            <FilterSelect label="OS" value={state.os} onChange={(v) => set({ os: v })} any="All" options={opts("os")} />
            <FilterSelect label="Status" value={state.status} onChange={(v) => set({ status: v })} any="Any" single options={[["pending", "Pending (any OS)"], ["partly", "Partly decided"], ["decided", "Decided"]]} />
            <FilterSelect label="Suggested" value={state.suggested} onChange={(v) => set({ suggested: v })} any="Any" options={[["Yes", "Feasible"], ["No", "Not feasible"], ["To be decided", "To be decided"]]} />
            <FilterSelect label="Missing" value={state.missing} onChange={(v) => set({ missing: v })} any="Any" options={[["node_type", "No node type"], ["domain", "No domain"], ["msp", "No MSP"]]} />
          </div>
        } />
    </div>
  );
}

/* ================================================================ one row: decide its OS versions and nodes */
type Prev = { key: any[]; decision: string | null; remark: string | null };

function DecideScreen({ id, onBack, onChanged }: { id: string; onBack: () => void; onChanged: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["feasibility-row", id], queryFn: () => api<any>("/api/feasibility/combos/row", { params: { id } }) });
  const row = q.data;
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const [show, setShow] = React.useState<"all" | "pending" | "decided">("all");
  const [sugg, setSugg] = React.useState<string>("");
  const [remark, setRemark] = React.useState("");
  const [working, setWorking] = React.useState(false);
  React.useEffect(() => { setSel(new Set()); }, [id]);

  const subs: any[] = row?.os_rows || [];
  const visible = subs.filter((g) => (show === "all" || (show === "pending" ? !g.decision : !!g.decision)) && (!sugg || g.suggested === sugg));
  const selected = subs.filter((g) => sel.has(g.id));
  const allVisibleOn = visible.length > 0 && visible.every((g) => sel.has(g.id));
  const toggleAll = () => setSel((s) => { const n = new Set(s); visible.forEach((g) => (allVisibleOn ? n.delete(g.id) : n.add(g.id))); return n; });

  const reload = () => { qc.invalidateQueries({ queryKey: ["feasibility-row", id] }); onChanged(); };
  /** Put the previous decisions back (one call per distinct previous decision + remark). */
  const undo = async (prev: Prev[]) => {
    const groups = new Map<string, Prev[]>();
    prev.forEach((p) => { const k = `${p.decision}|${p.remark ?? ""}`; groups.set(k, [...(groups.get(k) || []), p]); });
    try {
      for (const ps of groups.values()) {
        const p0 = ps[0];
        await decideApi(p0.decision ? { action: "mark", feasible: p0.decision, remark: p0.remark || undefined, keys: ps.map((p) => p.key) } : { action: "reset", keys: ps.map((p) => p.key) });
      }
      toast.success("Undone");
      reload();
    } catch (e: any) { toast.error(e.message); }
  };
  /** Decide OS versions straight away (no dialog): fast, with Undo on the toast. */
  const apply = async (action: Action, gs: any[], feasible?: "Yes" | "No") => {
    if (!gs.length) return;
    const prev: Prev[] = gs.map((g) => ({ key: g.keys, decision: g.decision, remark: g.remark }));
    setWorking(true);
    try {
      const r = await decideApi({ action, feasible, keys: gs.map((g) => g.keys), remark: remark.trim() || undefined });
      const verb = action === "mark" ? `Marked ${feasible === "Yes" ? "feasible" : "not feasible"}` : action === "accept" ? "Suggestions accepted" : "Reset to pending";
      toast.success(`${verb} · ${fmtN(r.combos_changed)} OS, ${fmtN(r.nodes_changed)} nodes changed`, { duration: 10_000, action: { label: "Undo", onClick: () => undo(prev) } });
      setSel(new Set());
      reload();
    } catch (e: any) { toast.error(e.message); } finally { setWorking(false); }
  };

  if (q.isError) return (
    <div>
      <Button variant="ghost" onClick={onBack}><ArrowLeft /> All rows</Button>
      <Empty className="mt-6">{(q.error as any)?.message || "This row no longer exists"}</Empty>
    </div>
  );
  const pend = subs.filter((g) => !g.decision);
  const acceptable = pend.filter((g) => g.suggested !== "To be decided");
  const scope = selected.length ? selected : visible;
  const scopeLabel = selected.length ? `${selected.length} selected OS` : `all ${visible.length} shown OS`;

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button variant="ghost" onClick={onBack}><ArrowLeft /> All rows</Button>
        <span className="text-muted">/</span>
        <span className="text-[13px] text-fg-2">Decide feasibility</span>
      </div>
      {!row ? <div className="h-40 animate-pulse rounded-xl bg-surface-2" /> : (
        <>
          <div className="mb-4 flex flex-wrap items-end gap-x-6 gap-y-2">
            <div className="min-w-0">
              <h1 className="text-[22px] font-semibold tracking-tight">{row.lob}</h1>
              <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[13px] text-fg-2">
                <span>MSP {dim(row.msp, "MSP")}</span><span className="text-muted">·</span>
                <span>Domain {dim(row.domain, "domain")}</span><span className="text-muted">·</span>
                <span>Node type {dim(row.node_type, "node type")}</span>
                <StatusBadge s={row.status} />
              </div>
            </div>
          </div>
          <KpiGrid className="mb-4 grid-cols-[repeat(auto-fill,minmax(150px,1fr))]">
            <Kpi label="Nodes" value={row.nodes} tone="info" foot={`${row.combos} OS version${row.combos === 1 ? "" : "s"}`} />
            <Kpi label="EDR installed" value={row.installed} tone="good" foot={`${fmtN(row.not_installed)} without EDR`} />
            <Kpi label="Feasible" value={row.feasible} tone="good" foot="decided or suggested" />
            <Kpi label="Not feasible" value={row.not_feasible} tone="crit" foot={row.to_be_decided ? `${fmtN(row.to_be_decided)} to be decided` : undefined} />
            <Kpi label="Pending OS" value={row.pending_combos} tone="warn" foot={`${fmtN(row.pending_nodes)} nodes on a suggestion`} />
            <Kpi label="Inventory says" value={`${fmtN(row.inv_feasible)} / ${fmtN(row.inv_not_feasible)}`} tone="violet" foot={`feasible / not · ${fmtN(row.inv_installed)} claim EDR`} />
          </KpiGrid>
          {row.remark && <p className="mb-3 text-[12.5px] text-fg-2"><b className="text-fg">Why the suggestion:</b> {row.remark}</p>}

          <Card className="mb-5 overflow-hidden">
            <div className="flex flex-wrap items-center gap-2 border-b border-border px-3.5 py-2.5">
              <span className="font-semibold">OS versions</span>
              <span className="ml-1 flex flex-wrap gap-1">
                <Chip on={show === "all"} onClick={() => setShow("all")} count={subs.length}>All</Chip>
                <Chip on={show === "pending"} onClick={() => setShow("pending")} count={pend.length}>Pending</Chip>
                <Chip on={show === "decided"} onClick={() => setShow("decided")} count={subs.length - pend.length}>Decided</Chip>
              </span>
              <span className="mx-1 h-5 w-px bg-border" />
              <span className="flex flex-wrap gap-1">
                {(["Yes", "No", "To be decided"] as const).map((s) => {
                  const n = subs.filter((g) => g.suggested === s).length;
                  return n ? <Chip key={s} on={sugg === s} onClick={() => setSugg(sugg === s ? "" : s)} count={n}>Suggested {yn(s).toLowerCase()}</Chip> : null;
                })}
              </span>
              {acceptable.length > 0 && <Button size="sm" className="ml-auto" disabled={working} onClick={() => apply("accept", acceptable)}><CheckCheck /> Accept all {acceptable.length} suggestions</Button>}
            </div>
            <div className="flex flex-wrap items-center gap-2 border-b border-border bg-surface-2/60 px-3.5 py-2 text-[12.5px]">
              <b>{scopeLabel}</b><span className="text-muted">→</span>
              <Button size="sm" disabled={working || !scope.length} onClick={() => apply("mark", scope, "Yes")}><ShieldCheck /> Feasible</Button>
              <Button size="sm" disabled={working || !scope.length} onClick={() => apply("mark", scope, "No")}><ShieldOff /> Not feasible</Button>
              <Button size="sm" variant="ghost" disabled={working || !scope.some((g) => !g.decision && g.suggested !== "To be decided")} onClick={() => apply("accept", scope)}><CheckCheck /> Accept suggestion</Button>
              <Button size="sm" variant="ghost" disabled={working || !scope.some((g) => g.decision)} onClick={() => apply("reset", scope)}><RotateCcw /> Pending</Button>
              <input value={remark} onChange={(e) => setRemark(e.target.value)} placeholder="Remark for the decision (optional)"
                className="ml-auto h-8 w-[260px] max-w-full rounded-lg border border-border-strong bg-surface px-2.5 text-[12.5px]" />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-[12.5px]">
                <thead className="bg-surface-2 text-left text-[11px] text-muted"><tr>
                  <th className="w-9 px-3 py-2"><input type="checkbox" className="size-4 accent-[var(--accent)]" checked={allVisibleOn} onChange={toggleAll} aria-label="Select all shown" /></th>
                  <th className="px-3 py-2 font-medium">OS version</th><th className="px-3 py-2 font-medium">Suggested</th>
                  <th className="px-3 py-2 text-right font-medium">Nodes</th><th className="px-3 py-2 text-right font-medium">EDR</th>
                  <th className="px-3 py-2 text-right font-medium" title="What the inventory sheet says: feasible / not feasible">Inventory</th>
                  <th className="px-3 py-2 font-medium">Decision</th>
                </tr></thead>
                <tbody>
                  {visible.map((g) => (
                    <tr key={g.id} className={cn("border-t border-border align-top", sel.has(g.id) && "bg-accent-soft/40")}>
                      <td className="px-3 py-2"><input type="checkbox" className="size-4 accent-[var(--accent)]" checked={sel.has(g.id)} aria-label={`Select ${g.os || "unknown OS"}`}
                        onChange={() => setSel((s) => { const n = new Set(s); n.has(g.id) ? n.delete(g.id) : n.add(g.id); return n; })} /></td>
                      <td className="px-3 py-2">{g.os || <span className="italic text-muted">OS unknown</span>}
                        {g.os_status && g.os_status !== "Supported" && <Badge className="ml-1.5" tone={g.os_status === "Legacy" ? "warn" : "crit"}>{g.os_status === "Legacy" ? `Legacy${g.last_sensor ? ` · ${g.last_sensor}` : ""}` : "No sensor"}</Badge>}
                        {g.overrides > 0 && <span className="block text-[11px] text-violet-fg">{g.overrides} node decision{g.overrides === 1 ? "" : "s"}</span>}</td>
                      <td className="px-3 py-2"><Suggested v={g.suggested} remark={g.suggested_remark} /></td>
                      <td className="px-3 py-2 text-right tabular">{fmtN(g.nodes)}</td>
                      <td className="px-3 py-2 text-right tabular"><span className={g.installed ? "text-good-fg" : "text-muted"}>{fmtN(g.installed)}</span></td>
                      <td className="px-3 py-2 text-right tabular text-fg-2">{g.inv_feasible || g.inv_not_feasible ? `${fmtN(g.inv_feasible)} / ${fmtN(g.inv_not_feasible)}` : <span className="text-muted">–</span>}</td>
                      <td className="px-3 py-2">
                        <DecisionToggle g={g} disabled={working} onPick={(v) => v ? apply("mark", [g], v) : apply("reset", [g])} />
                        {g.decision && <span className="mt-1 block text-[11px] text-muted">{g.remark ? `${g.remark} · ` : ""}{fmtRel(g.set_at)}{g.set_by ? ` · ${g.set_by}` : ""}</span>}
                      </td>
                    </tr>
                  ))}
                  {!visible.length && <tr><td colSpan={7}><Empty>No OS versions match</Empty></td></tr>}
                </tbody>
              </table>
            </div>
          </Card>
          <RowNodes row={row} onChanged={reload} />
        </>
      )}
    </div>
  );
}

/** Pending | Feasible | Not feasible for one OS version; the suggested choice carries a dashed outline. */
function DecisionToggle({ g, onPick, disabled }: { g: any; onPick: (v: "Yes" | "No" | null) => void; disabled?: boolean }) {
  const opt = (v: "Yes" | "No" | null, label: string) => {
    const on = (g.decision ?? null) === v;
    const hint = !g.decision && v && g.suggested === v;
    return (
      <button key={label} disabled={disabled || on} onClick={() => onPick(v)}
        className={cn("h-7 rounded-md px-2.5 text-xs font-medium transition-colors disabled:cursor-default",
          on ? (v === "Yes" ? "bg-good-soft text-good-fg" : v === "No" ? "bg-crit-soft text-crit-fg" : "bg-surface-3 text-fg")
            : "text-fg-2 hover:bg-surface-2 hover:text-fg",
          hint && "outline-dashed outline-1 -outline-offset-2 " + (v === "Yes" ? "outline-good" : "outline-crit"))}
        title={hint ? "Suggested" : undefined}>{label}</button>
    );
  };
  return <div className="inline-flex rounded-lg border border-border-strong bg-surface p-0.5">{opt(null, "Pending")}{opt("Yes", "Feasible")}{opt("No", "Not feasible")}</div>;
}

/** The nodes of the row; a decision here is a single-node override (wins over the OS decision). */
function RowNodes({ row, onChanged }: { row: any; onChanged: () => void }) {
  const confirm = useConfirm();
  const [st, setSt] = React.useState<Record<string, string>>({});
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const [allMatch, setAllMatch] = React.useState<{ filter: Record<string, string>; total: number } | null>(null);
  const setState = React.useCallback((patch: Record<string, string | number | undefined>, opts?: { resetPage?: boolean }) => setSt((o) => {
    const n: Record<string, string> = { ...o };
    Object.entries(patch).forEach(([k, v]) => (v === undefined || v === null || v === "" ? delete n[k] : (n[k] = String(v))));
    if (opts?.resetPage !== false && !("page" in patch)) delete n.page;
    return n;
  }), []);
  const fixed = React.useMemo(() => ({ row: JSON.stringify(row.keys) }), [row.keys]);
  const fk = ["os_key", "edr", "feasible", "state", "gap", "q"].map((k) => st[k] || "").join("~");
  React.useEffect(() => { setSel(new Set()); setAllMatch(null); }, [fk]);
  const nSel = allMatch ? allMatch.total : sel.size;

  const override = async (feasible: "Yes" | "No" | null) => {
    const body: any = { feasible };
    if (allMatch) body.filter = allMatch.filter;
    else body.items = [...sel].map((k) => { const [lob_id, ...rest] = k.split("|"); return { lob_id: +lob_id, item_key: rest.join("|") }; });
    if (nSel > 1 && !(await confirm({ title: feasible ? `Set ${fmtN(nSel)} nodes ${feasible === "Yes" ? "feasible" : "not feasible"}?` : `${fmtN(nSel)} nodes follow their OS decision again?`,
      body: feasible ? "Each node gets its own decision, which wins over the OS decision." : "Their own decisions are removed.", ok: "Apply", danger: feasible === "No" }))) return;
    try {
      const r = await api<any>("/api/feasibility/override", { method: "POST", body });
      toast.success(`${fmtN(r.updated)} node${r.updated === 1 ? "" : "s"} updated · ${fmtN(r.nodes_changed)} verdicts changed`);
      setSel(new Set()); setAllMatch(null);
      onChanged();
    } catch (e: any) { toast.error(e.message); }
  };
  const one = (r: any, feasible: "Yes" | "No" | null) => api<any>("/api/feasibility/override", { method: "POST", body: { feasible, items: [{ lob_id: r.lob_id, item_key: r.item_key }] } })
    .then(() => { toast.success(feasible ? "Node decision saved" : "Node follows its OS decision again"); onChanged(); }).catch((e) => toast.error(e.message));

  const cols: Column[] = [
    { key: "ip", label: "IP", render: (r) => <Mono>{r.ip}</Mono> },
    { key: "node_name", label: "Node name" },
    { key: "os", label: "OS", render: (r) => <OsCell os={r.os_resolved} src={r.os_source} /> },
    { key: "edr", label: "CrowdStrike", render: (r) => <EdrBadge s={r.edr_state} /> },
    { key: "inv", label: "Inventory says", sort: false, render: (r) => <InvSays r={r} /> },
    { key: "feasible", label: "Verdict", render: (r) => <NodeVerdict v={r.feasible} state={r.feasible_state} title={r.feasible_reason} /> },
    { key: "reason", label: "Reason", wrap: true, render: (r) => <span className="text-[12px]">{r.feasible_reason}</span> },
    { key: "act", label: "", sort: false, render: (r) => (
      <Menu width={220} trigger={<Button size="icon" variant="ghost" aria-label="Decide node"><MoreHorizontal /></Button>} items={[
        { label: "Node feasible", icon: <ShieldCheck />, onSelect: () => one(r, "Yes") },
        { label: "Node not feasible", icon: <ShieldOff />, onSelect: () => one(r, "No") },
        ...(r.feasible_source === "node" ? ["sep" as const, { label: "Follow the OS decision", icon: <RotateCcw />, onSelect: () => one(r, null) }] : []),
      ]} />
    ) },
  ];
  const osOpts = (row.os_rows as any[]).map((g) => ({ value: g.os_key || "(blank)", label: `${g.os || "OS unknown"} (${fmtN(g.nodes)})` }));
  return (
    <div>
      <h2 className="mb-1 text-[15px] font-semibold">Nodes</h2>
      <p className="mb-2 text-[12.5px] text-muted">For exceptions: a decision on a node wins over its OS decision above. Select nodes (or all matching a filter) and decide them together.</p>
      {nSel > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-1.5 rounded-xl border border-accent/40 bg-accent-soft px-3 py-2 text-[12.5px]">
          <b>{allMatch ? `All ${fmtN(allMatch.total)} matching nodes` : `${fmtN(sel.size)} nodes selected`}</b><span className="text-muted">→</span>
          <Button size="sm" onClick={() => override("Yes")}><ShieldCheck /> Feasible</Button>
          <Button size="sm" onClick={() => override("No")}><ShieldOff /> Not feasible</Button>
          <Button size="sm" variant="ghost" onClick={() => override(null)}><Undo2 /> Follow OS decision</Button>
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => { setSel(new Set()); setAllMatch(null); }}>Clear selection</Button>
        </div>
      )}
      <DataTable endpoint="/api/feasibility/nodes" exportPath="/api/feasibility/export" columns={cols} state={st} setState={setState} fixed={fixed}
        storageKey="feasibility-row-nodes-2" noun="nodes" rowKey={(r: any) => `${r.lob_id}|${r.item_key}`} onReset={() => setSt({})} maxHeight="70vh"
        selected={sel} onSelectedChange={(s) => { setAllMatch(null); setSel(s); }} selectedCount={allMatch ? allMatch.total : undefined}
        onSelectAllMatching={(filter, total) => { setSel(new Set()); setAllMatch({ filter, total }); }}
        filters={
          <div className="flex w-full flex-wrap items-center gap-2">
            <SearchInput className="w-[200px] max-w-full" value={st.q || ""} onChange={(v) => setState({ q: v })} placeholder="IP, node name…" />
            <FilterSelect label="OS" value={st.os_key} onChange={(v) => setState({ os_key: v })} any="All" options={osOpts} />
            <FilterSelect label="CrowdStrike" value={st.edr} onChange={(v) => setState({ edr: v })} any="Any" options={[["Online", "Online"], ["Offline", "Offline"], ["Not Installed", "Not installed"]]} />
            <FilterSelect label="Verdict" value={st.feasible} onChange={(v) => setState({ feasible: v })} any="Any" options={[["Yes", "Feasible"], ["No", "Not feasible"], ["To be decided", "To be decided"]]} />
            <FilterSelect label="State" value={st.state} onChange={(v) => setState({ state: v })} any="Any" single options={[["decided", "Decided"], ["pending", "Pending"]]} />
            <FilterSelect label="Inventory gap" value={st.gap} onChange={(v) => setState({ gap: v })} any="Any" options={GAP_OPTS} />
          </div>
        } />
    </div>
  );
}

const GAP_OPTS: [string, string][] = [["claimed_missing", "Claims installed · not in CrowdStrike"], ["claimed_offline", "Claims installed · offline"],
  ["feasible_missing", "Feasible · not installed"], ["not_feasible_installed", "Not feasible · installed"], ["unclaimed_installed", "Says not installed · installed"],
  ["decision_differs", "Feasibility ≠ decision here"]];
const InvSays = ({ r }: { r: any }) => (
  <span className="block whitespace-nowrap text-[12px] leading-[17px]">
    <span className="text-muted">Installed </span>{r.edr_installed || <span className="text-muted">–</span>}
    <span className="block"><span className="text-muted">Feasible </span>{r.edr_feasible || <span className="text-muted">–</span>}</span>
  </span>
);

/* ================================================================ inventory vs reality */
const GAP_TONE: Record<string, string> = { crit: "crit", serious: "serious", warn: "warn", info: "info", violet: "violet" };

function GapsView({ state, set, replaceAll, gaps, lobs }: { state: Record<string, string>; set: any; replaceAll: (o: Record<string, string>) => void; gaps: any; lobs: any[] }) {
  const gap = state.gap || "claimed_missing";
  const cur = (gaps?.gaps || []).find((g: any) => g.id === gap);
  const cols: Column[] = [
    { key: "lob", label: "LOB", render: (r) => <b>{r.lob}</b> },
    { key: "ip", label: "IP", render: (r) => <Mono>{r.ip}</Mono> },
    { key: "node_name", label: "Node name" },
    { key: "msp", label: "MSP", render: (r) => dim(r.msp, "MSP") },
    { key: "domain", label: "Domain", render: (r) => dim(r.domain, "domain") },
    { key: "node_type", label: "Node type", render: (r) => dim(r.node_type, "node type") },
    { key: "os", label: "OS", render: (r) => <OsCell os={r.os_resolved} src={r.os_source} /> },
    { key: "inv", label: "Inventory says", sort: false, render: (r) => <InvSays r={r} /> },
    { key: "edr", label: "CrowdStrike", render: (r) => <EdrBadge s={r.edr_state} /> },
    { key: "feasible", label: "Decided here", render: (r) => <NodeVerdict v={r.feasible} state={r.feasible_state} title={r.feasible_reason} /> },
  ];
  const t = gaps?.totals;
  return (
    <div>
      {t && (
        <p className="mb-3 text-[12.5px] text-fg-2">
          Compares each LOB inventory's <b>EDR Installed</b> and <b>EDR Feasible</b> columns with CrowdStrike and with the decisions on this page.
          {" "}{fmtN(t.has_installed)} of {fmtN(t.nodes)} nodes fill EDR Installed, {fmtN(t.has_feasible)} fill EDR Feasible; nodes leaving a column empty are not counted in its gaps.
        </p>
      )}
      <KpiGrid className="mb-4 grid-cols-[repeat(auto-fill,minmax(200px,1fr))]">
        {(gaps?.gaps || Array.from({ length: 6 }, (_, i) => ({ id: String(i), label: "…", nodes: "–", tone: "neutral" }))).map((g: any) => (
          <Kpi key={g.id} label={g.label} value={g.nodes} tone={GAP_TONE[g.tone] || "neutral"} foot={g.hint} active={g.id === gap} onClick={() => replaceAll({ tab: "gaps", gap: g.id })} />
        ))}
      </KpiGrid>
      {gaps?.by_lob?.length > 1 && (
        <Card className="mb-4 overflow-x-auto">
          <table className="w-full text-[12.5px]">
            <thead className="bg-surface-2 text-left text-[11px] text-muted"><tr>
              <th className="px-3 py-2 font-medium">LOB</th><th className="px-3 py-2 text-right font-medium">Nodes</th>
              {gaps.gaps.map((g: any) => <th key={g.id} className={cn("px-3 py-2 text-right font-medium", g.id === gap && "text-accent-fg")}>{GAP_OPTS.find((o) => o[0] === g.id)?.[1]}</th>)}
            </tr></thead>
            <tbody>
              {gaps.by_lob.map((r: any) => (
                <tr key={r.lob_id} className={cn("border-t border-border", state.lob === String(r.lob_id) && "bg-accent-soft/40")}>
                  <td className="px-3 py-1.5"><button className="font-medium hover:underline" onClick={() => set({ lob: state.lob === String(r.lob_id) ? undefined : String(r.lob_id) })}>{r.lob}</button></td>
                  <td className="px-3 py-1.5 text-right tabular text-muted">{fmtN(r.nodes)}</td>
                  {gaps.gaps.map((g: any) => (
                    <td key={g.id} className="px-3 py-1.5 text-right tabular">
                      {r[g.id] ? <button className={cn("hover:underline", g.id === gap && state.lob === String(r.lob_id) ? "font-semibold text-accent-fg" : "")} onClick={() => replaceAll({ tab: "gaps", gap: g.id, lob: String(r.lob_id) })}>{fmtN(r[g.id])}</button> : <span className="text-muted">0</span>}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      <DataTable endpoint="/api/feasibility/nodes" exportPath="/api/feasibility/export" columns={cols} state={state} setState={set} fixed={{ gap }} omit={["tab"]}
        title={cur?.label} storageKey="feasibility-gaps" noun="nodes" rowKey={(r: any) => `${r.lob_id}|${r.item_key}`} onReset={() => replaceAll({ tab: "gaps", gap })}
        emptyText={<Empty>No nodes with this gap — the inventory agrees with CrowdStrike here</Empty>}
        filters={
          <div className="flex w-full flex-wrap items-center gap-2">
            <SearchInput className="w-[220px] max-w-full" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="IP, node name, OS…" />
            <FilterSelect label="LOB" value={state.lob} onChange={(v) => set({ lob: v })} any="All" options={lobs.map((o: any) => ({ value: o.value, label: o.label }))} />
            <FilterSelect label="Node type" value={state.node_type} onChange={(v) => set({ node_type: v })} any="All" options={[["(blank)", "No node type"]]} />
            <FilterSelect label="Domain" value={state.domain} onChange={(v) => set({ domain: v })} any="All" options={[["(blank)", "No domain"]]} />
          </div>
        } />
    </div>
  );
}

/** Download the feasibility sheet for everything, or one LOB / inventory type / node type at a time. */
function SheetDialog({ open, onOpenChange, lobs }: { open: boolean; onOpenChange: (v: boolean) => void; lobs: { id: string; name: string }[] }) {
  const [lob, setLob] = React.useState("");
  const [type, setType] = React.useState("");
  const [nt, setNt] = React.useState("");
  const { data: types } = useQuery({ queryKey: ["lob-types", lob], enabled: !!lob && open, queryFn: () => api<any>(`/api/lobs/${lob}/types`) });
  const { data: dims } = useQuery({ queryKey: ["feasibility-dims"], enabled: open, queryFn: () => api<any>("/api/feasibility") });
  const typeOpts: [string, string][] = [["main", "Main inventory"], ...((types?.rows || []) as any[]).map((t) => [String(t.id), `${t.name} (${fmtN(t.nodes)} nodes)`] as [string, string])];
  const download = () => { downloadExcel("/api/feasibility/sheet", { lob: lob || undefined, type: type || undefined, node_type: nt || undefined }); onOpenChange(false); };
  return (
    <Modal open={open} onOpenChange={onOpenChange} title="Download feasibility sheet"
      footer={<><Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button><Button variant="primary" onClick={download}><Download /> Download</Button></>}>
      <p className="mb-4 text-[13px] text-fg-2">
        One row per Node Type + OS pair with <b>Feasible</b> and <b>Suggested</b>. A Yes / No you fill in becomes the decision of every
        matching row on this page (in the LOB of the sheet, or every LOB). Upload it with <b>Upload sheet</b>.
      </p>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="LOB">
          <Select className="max-w-none" value={lob} onChange={(v) => { setLob(v); setType(""); }} placeholder="All LOBs" options={lobs.map((l) => ({ value: l.id, label: l.name.replace(/ \(\d+\)$/, "") }))} />
        </Field>
        <Field label="Inventory type" hint={lob ? undefined : "pick a LOB first"}>
          <Select className="max-w-none" value={type} onChange={setType} placeholder="All types" options={lob ? typeOpts : []} disabled={!lob} />
        </Field>
        <Field label="Node type">
          <Select className="max-w-none" value={nt} onChange={setNt} placeholder="All node types" options={((dims?.dims?.node_type || []) as any[]).filter((a) => a.key).map((a) => a.value)} />
        </Field>
      </div>
    </Modal>
  );
}
