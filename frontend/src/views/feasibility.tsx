"use client";
import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CheckCheck, Download, FileSpreadsheet, List, MoreHorizontal, RotateCcw, ShieldCheck, ShieldOff, Upload } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { api, apiUpload, downloadExcel } from "@/lib/api";
import { useUrlState } from "@/lib/hooks";
import { fmtN, fmtRel } from "@/lib/format";
import { Badge, Button, Field, FilterSelect, Kpi, KpiGrid, Menu, Modal, PageHeader, SearchInput, Select, Sheet, useConfirm } from "@/components/ui";
import { DataTable, type Column } from "@/components/data-table";
import { EdrBadge, Mono, OsCell } from "@/components/badges";

type Action = "mark" | "accept" | "reset";
type Target = { rows: any[][] } | { keys: any[][] } | { filter: Record<string, string> };
const FILTER_KEYS = ["lob", "msp", "domain", "node_type", "os", "status", "suggested", "q"];

/** Solid chip = a decision; dashed outline = only a suggestion. */
function Suggested({ v, remark }: { v?: string; remark?: string }) {
  const cls = v === "Yes" ? "border-good text-good-fg" : v === "No" ? "border-crit text-crit-fg" : "border-warn text-warn-fg";
  return (
    <div className="min-w-[180px]">
      <span className={`inline-flex whitespace-nowrap rounded-full border border-dashed px-2 text-[11px] font-semibold leading-[18px] ${cls}`}>
        {v === "Yes" ? "Feasible" : v === "No" ? "Not feasible" : "To be decided"}
      </span>
      {remark && <span className="mt-0.5 block text-[11.5px] text-fg-2">{remark}</span>}
    </div>
  );
}
function NodeVerdict({ v, state, title }: { v?: string; state?: string; title?: string }) {
  if (state === "decided") return <Badge tone={v === "Yes" ? "good" : v === "No" ? "crit" : "warn"} title={title}>{v === "Yes" ? "Feasible" : v === "No" ? "Not feasible" : "To be decided"}</Badge>;
  return <span title={title} className="inline-flex whitespace-nowrap rounded-full border border-dashed border-warn px-2 text-[11px] font-semibold leading-[18px] text-warn-fg">Suggested: {v === "Yes" ? "Yes" : v === "No" ? "No" : "?"}</span>;
}
const StatusBadge = ({ s }: { s?: string }) => s === "decided" ? <Badge tone="violet">Decided</Badge>
  : s === "partly" ? <span className="inline-flex whitespace-nowrap rounded-full border border-violet bg-violet-soft/50 px-2 text-[11px] font-semibold leading-[18px] text-violet-fg">Partly decided</span>
  : <span className="inline-flex whitespace-nowrap rounded-full border border-dashed border-warn px-2 text-[11px] font-semibold leading-[18px] text-warn-fg">Pending</span>;

function RemarkBox({ onChange }: { onChange: (v: string) => void }) {
  return <Field label="Remark (optional)" className="mt-3"><input className="h-8.5 rounded-lg border border-border-strong bg-surface px-2.5 text-[13px]" placeholder="e.g. OT segment, vendor-managed appliance…" onChange={(e) => onChange(e.target.value)} /></Field>;
}

/** OS sub-rows of one LOB + MSP + Domain + Node Type row: suggestion, decision and actions per OS group. */
function OsRows({ row, run, onNodes }: { row: any; run: (a: Action, t: Target, what: string, f?: "Yes" | "No") => void; onNodes: (r: any) => void }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-border bg-surface">
      <table className="w-full text-[12.5px]">
        <thead className="bg-surface-2 text-left text-[11px] text-muted"><tr>
          <th className="px-3 py-1.5 font-medium">OS version</th><th className="px-3 py-1.5 font-medium">Suggested</th>
          <th className="px-3 py-1.5 text-right font-medium">Nodes</th><th className="px-3 py-1.5 text-right font-medium">Installed</th>
          <th className="px-3 py-1.5 text-right font-medium">Not installed</th><th className="px-3 py-1.5 font-medium">Decision</th><th className="w-10" />
        </tr></thead>
        <tbody>
          {row.os_rows.map((g: any) => {
            const t: Target = { keys: [g.keys] };
            const name = `${[row.lob, row.msp, row.domain, row.node_type].filter(Boolean).join(" / ")} / ${g.os || "(unknown OS)"}`;
            return (
              <tr key={g.id} className="border-t border-border align-top">
                <td className="px-3 py-1.5">{g.os || <span className="text-muted">(unknown)</span>}{g.os_status && g.os_status !== "Supported" && <Badge className="ml-1.5" tone={g.os_status === "Legacy" ? "warn" : "crit"}>{g.os_status === "Legacy" ? "Legacy" : "No sensor"}</Badge>}</td>
                <td className="px-3 py-1.5"><Suggested v={g.suggested} remark={g.suggested_remark} /></td>
                <td className="px-3 py-1.5 text-right"><button className="tabular text-accent-fg hover:underline" onClick={() => onNodes({ ...g, lob: row.lob })}>{fmtN(g.nodes)}</button></td>
                <td className="px-3 py-1.5 text-right tabular">{fmtN(g.installed)}</td>
                <td className="px-3 py-1.5 text-right tabular">{fmtN(g.nodes - g.installed)}</td>
                <td className="px-3 py-1.5">{g.decision ? (
                  <span><Badge tone={g.decision === "Yes" ? "good" : "crit"}>{g.decision === "Yes" ? "Feasible" : "Not feasible"}</Badge>
                    {g.remark && <span className="mt-0.5 block text-[11.5px] text-fg-2">{g.remark}</span>}
                    <span className="block text-[11px] text-muted">{fmtRel(g.set_at)}{g.set_by ? ` · ${g.set_by}` : ""}</span></span>
                ) : <StatusBadge s="pending" />}</td>
                <td className="px-2 py-1">
                  <Menu width={230} trigger={<Button size="icon" variant="ghost" aria-label={`Decide ${g.os || "unknown OS"}`}><MoreHorizontal /></Button>} items={[
                    { label: "Mark feasible", icon: <ShieldCheck />, onSelect: () => run("mark", t, name, "Yes") },
                    { label: "Mark not feasible", icon: <ShieldOff />, onSelect: () => run("mark", t, name, "No") },
                    ...(!g.decision && g.suggested !== "To be decided" ? [{ label: "Accept suggestion", icon: <CheckCheck />, onSelect: () => run("accept", t, name) }] : []),
                    ...(g.decision ? [{ label: "Reset to pending", icon: <RotateCcw />, danger: true, onSelect: () => run("reset", t, name) }] : []),
                    "sep",
                    { label: "Nodes…", hint: "single-node decisions", icon: <List />, onSelect: () => onNodes({ ...g, lob: row.lob }) },
                  ]} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** EDR feasibility: one row per LOB + MSP + Domain + Node Type (OS versions consolidated, expand for one sub-row per OS). */
export default function Feasibility() {
  const qc = useQueryClient();
  const confirm = useConfirm();
  const [state, set, replaceAll] = useUrlState();
  const [sel, setSel] = React.useState<Set<string>>(new Set());
  const [allMatch, setAllMatch] = React.useState<{ filter: Record<string, string>; total: number } | null>(null);
  const [meta, setMeta] = React.useState<any>(null);
  const [drill, setDrill] = React.useState<any>(null);
  const [sheetOpen, setSheetOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement>(null);
  const filterKey = FILTER_KEYS.map((k) => state[k] || "").join("~");
  React.useEffect(() => { setSel(new Set()); setAllMatch(null); }, [filterKey]);

  const refreshAfterChange = () => {
    qc.invalidateQueries({ predicate: (x) => String(x.queryKey[0]).includes("feasib") });
    qc.invalidateQueries({ predicate: (x) => !String(x.queryKey[0]).includes("feasib"), refetchType: "none" });
  };
  const facets = meta?.facets || {};
  const opts = (k: string) => ((facets[k] || []) as any[]).map((o) => ({ value: o.value, label: `${o.label} (${fmtN(o.rows)})` }));
  const totals = meta?.totals;
  const filterNow = Object.fromEntries(FILTER_KEYS.filter((k) => state[k]).map((k) => [k, state[k]]));

  /** Dry run -> confirmation with rows / nodes that change -> apply. */
  const run = async (action: Action, target: Target, what: string, feasible?: "Yes" | "No") => {
    const body = { action, feasible, ...target };
    let dry: any;
    try { dry = await api<any>("/api/feasibility/combos/decide", { method: "POST", body: { ...body, dry_run: true } }); } catch (e: any) { toast.error(e.message); return; }
    let remark = "";
    const verb = action === "mark" ? (feasible === "Yes" ? "Mark feasible" : "Mark not feasible") : action === "accept" ? "Accept suggestion" : "Reset to pending";
    const ok = await confirm({
      title: `${verb}: ${what}`,
      ok: `${verb} (${fmtN(dry.nodes_changed)} node${dry.nodes_changed === 1 ? "" : "s"})`,
      danger: action === "reset" || feasible === "No",
      body: (
        <div>
          <p>In scope: <b>{fmtN(dry.rows)}</b> row{dry.rows === 1 ? "" : "s"}, <b>{fmtN(dry.combos)}</b> OS combination{dry.combos === 1 ? "" : "s"}, <b>{fmtN(dry.nodes)}</b> node{dry.nodes === 1 ? "" : "s"}.</p>
          <p className="mt-1">Will change: <b>{fmtN(dry.combos_changed)}</b> OS combination{dry.combos_changed === 1 ? "" : "s"} and <b>{fmtN(dry.nodes_changed)}</b> node{dry.nodes_changed === 1 ? "" : "s"}.</p>
          <p className="mt-2 text-[12px] text-muted">
            {action === "accept" ? "Each pending OS combination with a Feasible / Not feasible suggestion takes its own suggestion; the suggestion remark becomes the decision remark unless you write one."
              : action === "reset" ? "The decisions are removed: these OS combinations are pending again and their nodes follow the suggestion. Single-node overrides stay."
              : "Every OS combination in scope takes this decision; its nodes follow, except nodes with their own override."}
          </p>
          {action !== "reset" && <RemarkBox onChange={(v) => (remark = v)} />}
        </div>
      ),
    });
    if (!ok) return;
    try {
      const r = await api<any>("/api/feasibility/combos/decide", { method: "POST", body: { ...body, remark: remark || undefined } });
      toast.success(`${verb}: ${fmtN(r.combos_changed)} OS combinations, ${fmtN(r.nodes_changed)} nodes changed`);
      setSel(new Set()); setAllMatch(null);
      refreshAfterChange();
    } catch (e: any) { toast.error(e.message); }
  };
  const target = (): [Target, string] => allMatch
    ? [{ filter: allMatch.filter }, `all ${fmtN(allMatch.total)} matching rows`]
    : [{ rows: [...sel].map((s) => JSON.parse(s)) }, `${fmtN(sel.size)} selected row${sel.size === 1 ? "" : "s"}`];
  const bulk = (a: Action, f?: "Yes" | "No") => { const [t, w] = target(); run(a, t, w, f); };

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

  const rowName = (r: any) => [r.lob, r.msp, r.domain, r.node_type].filter(Boolean).join(" / ");
  const cols: Column[] = [
    { key: "lob", label: "LOB", render: (r) => <b>{r.lob}</b> },
    { key: "msp", label: "MSP", render: (r) => r.msp || <span className="text-muted">–</span> },
    { key: "domain", label: "Domain", render: (r) => r.domain || <span className="text-muted">–</span> },
    { key: "node_type", label: "Node type", render: (r) => r.node_type || <span className="text-muted">–</span> },
    { key: "os", label: "OS versions", sort: false, render: (r) => (
      <span className="block max-w-[260px] truncate text-[12.5px]" title={r.os_list.join("\n")}>
        {r.os_list.slice(0, 3).join(", ")}{r.os_list.length > 3 && <span className="text-muted"> (+{r.os_list.length - 3})</span>}
      </span>
    ) },
    { key: "nodes", label: "Nodes", num: true, render: (r) => <span className="tabular">{fmtN(r.nodes)}</span> },
    { key: "installed", label: "EDR installed", num: true, render: (r) => <span className={r.installed ? "tabular text-good-fg" : "tabular text-muted"}>{fmtN(r.installed)}</span> },
    { key: "not_installed", label: "Not installed", num: true, render: (r) => <span className="tabular">{fmtN(r.not_installed)}</span> },
    { key: "feasible", label: "Feasible", num: true, render: (r) => <span className={r.feasible ? "tabular font-medium text-good-fg" : "tabular text-muted"}>{fmtN(r.feasible)}</span> },
    { key: "not_feasible", label: "Not feasible", num: true, render: (r) => <span className={r.not_feasible ? "tabular font-medium text-crit-fg" : "tabular text-muted"}>{fmtN(r.not_feasible)}{r.to_be_decided > 0 && <span className="block text-[11px] font-normal text-warn-fg">{fmtN(r.to_be_decided)} to decide</span>}</span> },
    { key: "status", label: "Status", render: (r) => (
      <span className="inline-flex flex-col gap-0.5">
        <StatusBadge s={r.status} />
        {r.status !== "decided" && <span className="text-[11px] text-muted">{fmtN(r.pending_nodes)} nodes / {r.pending_combos} OS pending</span>}
        {r.overrides > 0 && <span className="text-[11px] text-violet-fg" title="Nodes with their own decision">+{r.overrides} node decision{r.overrides === 1 ? "" : "s"}</span>}
      </span>
    ) },
    { key: "remark", label: "Remark", sort: false, wrap: true, render: (r) => <span className="block min-w-[220px] text-[12px] text-fg-2">{r.remark}</span> },
    { key: "decided", label: "Decision remark / at", wrap: true, render: (r) => r.set_at ? (
      <span className="block min-w-[150px] text-[12px]">{r.decision_remark && <span className="block">{r.decision_remark}</span>}<span className="text-muted" title={r.set_at}>{fmtRel(r.set_at)}{r.set_by ? ` · ${r.set_by}` : ""}</span></span>
    ) : <span className="text-muted">–</span> },
    { key: "act", label: "", sort: false, render: (r) => {
      const t: Target = { rows: [r.keys] };
      return (
        <Menu width={250} trigger={<Button size="icon" variant="ghost" aria-label="Decide row"><MoreHorizontal /></Button>} items={[
          { label: "Mark feasible", hint: `all ${r.combos} OS in this row`, icon: <ShieldCheck />, onSelect: () => run("mark", t, rowName(r), "Yes") },
          { label: "Mark not feasible", hint: `all ${r.combos} OS in this row`, icon: <ShieldOff />, onSelect: () => run("mark", t, rowName(r), "No") },
          ...(r.pending_combos > 0 ? [{ label: "Accept suggestion", hint: "each OS takes its own suggestion", icon: <CheckCheck />, onSelect: () => run("accept", t, rowName(r)) }] : []),
          ...(r.status !== "pending" ? [{ label: "Reset to pending", icon: <RotateCcw />, danger: true, onSelect: () => run("reset", t, rowName(r)) }] : []),
        ]} />
      );
    } },
  ];
  const nSel = allMatch ? allMatch.total : sel.size;

  return (
    <div>
      <PageHeader title="EDR feasibility"
        sub="One row per LOB + MSP + Domain + Node Type; click a row for one sub-row per OS. The console suggests feasibility from where EDR already runs and which OS the sensor supports; an OS combination stays Pending until you decide it. Nodes with EDR installed are feasible on their own; a single-node decision (Nodes…) wins over the row."
        actions={<>
          <Button onClick={() => downloadExcel("/api/sensor-support/export")} title="Every OS with its last sensor version, plus the N / N-1 / N-2 sensor builds"><Download /> OS vs sensor</Button>
          <Button onClick={() => setSheetOpen(true)}><FileSpreadsheet /> Feasibility sheet</Button>
          <Button variant="primary" onClick={() => fileRef.current?.click()} disabled={busy}><Upload /> Upload sheet</Button>
          <input ref={fileRef} type="file" accept=".xlsx,.xlsm" className="hidden" onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
        </>} />
      <SheetDialog open={sheetOpen} onOpenChange={setSheetOpen} lobs={(facets.lob || []).map((o: any) => ({ id: o.value, name: o.label }))} />

      <KpiGrid className="mb-4 grid-cols-[repeat(auto-fill,minmax(170px,1fr))]">
        <Kpi label="Rows" value={totals?.rows ?? "–"} tone="info" foot={meta ? `${fmtN(totals.combos)} OS combinations · ${fmtN(meta.summary.nodes)} nodes` : undefined} active={!Object.keys(filterNow).length} onClick={() => replaceAll({})} />
        <Kpi label="Pending rows" value={totals?.pending_rows ?? "–"} tone="warn" foot={meta ? `${fmtN(meta.summary.pending)} nodes on a suggestion` : undefined} active={state.status === "pending" && Object.keys(filterNow).length === 1} onClick={() => replaceAll({ status: "pending" })} />
        <Kpi label="Partly decided rows" value={totals?.partly_rows ?? "–"} tone="serious" active={state.status === "partly"} onClick={() => replaceAll({ status: "partly" })} />
        <Kpi label="Decided rows" value={totals?.decided_rows ?? "–"} tone="good" active={state.status === "decided"} onClick={() => replaceAll({ status: "decided" })} />
        <Kpi label="Nodes decided" value={meta ? `${meta.summary.nodes ? Math.round((1000 * meta.summary.decided) / meta.summary.nodes) / 10 : 0}%` : "–"} tone="violet"
          foot={meta ? `${fmtN(meta.summary.decided)} of ${fmtN(meta.summary.nodes)} (incl. EDR installed)` : undefined} />
      </KpiGrid>

      {nSel > 0 && (
        <div className="mb-2 flex flex-wrap items-center gap-1.5 rounded-xl border border-accent/40 bg-accent-soft/40 px-3 py-2 text-[12.5px]">
          <b>{allMatch ? `All ${fmtN(allMatch.total)} matching rows` : `${fmtN(sel.size)} rows selected`}</b><span className="text-muted">→</span>
          <Button size="sm" onClick={() => bulk("mark", "Yes")}><ShieldCheck /> Mark feasible</Button>
          <Button size="sm" onClick={() => bulk("mark", "No")}><ShieldOff /> Mark not feasible</Button>
          <Button size="sm" onClick={() => bulk("accept")}><CheckCheck /> Accept suggestion</Button>
          <Button size="sm" variant="ghost" onClick={() => bulk("reset")}><RotateCcw /> Reset to pending</Button>
          <Button size="sm" variant="ghost" className="ml-auto" onClick={() => { setSel(new Set()); setAllMatch(null); }}>Clear selection</Button>
        </div>
      )}
      <DataTable endpoint="/api/feasibility/combos" exportPath="/api/feasibility/combos/export" columns={cols} state={state} setState={set}
        storageKey="feasibility-rows" noun="rows" rowKey={(r: any) => r.id} onReset={() => replaceAll({})} onData={setMeta}
        renderExpanded={(r: any) => <OsRows row={r} run={run} onNodes={setDrill} />}
        selected={sel} onSelectedChange={(s) => { setAllMatch(null); setSel(s); }} selectedCount={allMatch ? allMatch.total : undefined}
        onSelectAllMatching={(filter, total) => { setSel(new Set()); setAllMatch({ filter: Object.fromEntries(Object.entries(filter).filter(([k]) => FILTER_KEYS.includes(k))), total }); }}
        filters={
          <div className="flex w-full flex-wrap items-center gap-2">
            <SearchInput className="w-[220px] max-w-full" value={state.q || ""} onChange={(v) => set({ q: v })} placeholder="Search rows, remarks…" />
            <FilterSelect label="LOB" value={state.lob} onChange={(v) => set({ lob: v })} any="All" options={opts("lob")} />
            <FilterSelect label="MSP" value={state.msp} onChange={(v) => set({ msp: v })} any="All" options={opts("msp")} />
            <FilterSelect label="Domain" value={state.domain} onChange={(v) => set({ domain: v })} any="All" options={opts("domain")} />
            <FilterSelect label="Node type" value={state.node_type} onChange={(v) => set({ node_type: v })} any="All" options={opts("node_type")} />
            <FilterSelect label="OS" value={state.os} onChange={(v) => set({ os: v })} any="All" options={opts("os")} />
            <FilterSelect label="Status" value={state.status} onChange={(v) => set({ status: v })} any="Any" single options={[["pending", "Pending (any OS)"], ["partly", "Partly decided"], ["decided", "Decided"]]} />
            <FilterSelect label="Suggested" value={state.suggested} onChange={(v) => set({ suggested: v })} any="Any" options={[["Yes", "Feasible"], ["No", "Not feasible"], ["To be decided", "To be decided"]]} />
          </div>
        } />

      <NodesSheet row={drill} onClose={() => setDrill(null)} onChanged={refreshAfterChange} />
    </div>
  );
}

/** The nodes of one row; a decision here is a single-node override (wins over the row's decision). */
function NodesSheet({ row, onClose, onChanged }: { row: any; onClose: () => void; onChanged: () => void }) {
  const [st, setSt] = React.useState<Record<string, string>>({});
  const confirm = useConfirm();
  React.useEffect(() => setSt({}), [row?.id]);
  const setState = React.useCallback((patch: Record<string, string | number | undefined>, opts?: { resetPage?: boolean }) => setSt((o) => {
    const n: Record<string, string> = { ...o };
    Object.entries(patch).forEach(([k, v]) => (v === undefined || v === null || v === "" ? delete n[k] : (n[k] = String(v))));
    if (opts?.resetPage !== false && !("page" in patch)) delete n.page;
    return n;
  }), []);
  const fixed = React.useMemo<Record<string, string>>(() => (row ? { combo: JSON.stringify(row.keys) } : ({} as Record<string, string>)), [row]);
  if (!row) return null;
  const override = async (r: any, feasible: "Yes" | "No" | null) => {
    if (!(await confirm({ title: feasible ? `Set ${r.node_name || r.ip} ${feasible === "Yes" ? "feasible" : "not feasible"}?` : `Clear the decision on ${r.node_name || r.ip}?`,
      body: feasible ? "1 node gets its own decision, which wins over the row's decision." : "1 node follows its row again.", ok: "Apply", danger: feasible === "No" }))) return;
    try {
      await api("/api/feasibility/override", { method: "POST", body: { feasible, items: [{ lob_id: r.lob_id, item_key: r.item_key }] } });
      toast.success(feasible ? "Node decision saved" : "Node follows its row again");
      onChanged();
    } catch (e: any) { toast.error(e.message); }
  };
  const cols: Column[] = [
    { key: "ip", label: "IP", render: (r) => <Mono>{r.ip}</Mono> },
    { key: "node_name", label: "Node name" },
    { key: "os", label: "OS", render: (r) => <OsCell os={r.os_resolved} src={r.os_source} /> },
    { key: "edr", label: "EDR", render: (r) => <EdrBadge s={r.edr_state} /> },
    { key: "feasible", label: "Verdict", render: (r) => <NodeVerdict v={r.feasible} state={r.feasible_state} title={r.feasible_reason} /> },
    { key: "reason", label: "Reason", wrap: true, render: (r) => (
      <span className="text-[12px]">{r.feasible_reason}{r.feasible_by || r.feasible_at ? <span className="block text-[11px] text-muted">{[r.feasible_by, r.feasible_at && fmtRel(r.feasible_at)].filter(Boolean).join(" · ")}</span> : null}</span>
    ) },
    { key: "act", label: "", sort: false, render: (r) => (
      <Menu width={220} trigger={<Button size="icon" variant="ghost" aria-label="Decide node"><MoreHorizontal /></Button>} items={[
        { label: "Node feasible", icon: <ShieldCheck />, onSelect: () => override(r, "Yes") },
        { label: "Node not feasible", icon: <ShieldOff />, onSelect: () => override(r, "No") },
        ...(r.feasible_source === "node" ? ["sep" as const, { label: "Follow the row again", icon: <RotateCcw />, onSelect: () => override(r, null) }] : []),
      ]} />
    ) },
  ];
  return (
    <Sheet open={!!row} onOpenChange={(o) => !o && onClose()} width={1100} title={[row.lob, row.msp, row.domain, row.node_type, row.os || "(unknown OS)"].filter(Boolean).join(" / ")}
      sub={`Row: ${row.decision ? `decided ${row.decision === "Yes" ? "feasible" : "not feasible"}` : `pending · suggested ${row.suggested}`} — a node decision here wins over the row`}>
      <DataTable endpoint="/api/feasibility/nodes" exportPath="/api/feasibility/export" columns={cols} state={st} setState={setState} fixed={fixed}
        storageKey="feasibility-row-nodes" noun="nodes" rowKey={(r: any) => `${r.lob_id}|${r.item_key}`} onReset={() => setSt({})} maxHeight="calc(100vh - 240px)" />
    </Sheet>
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
