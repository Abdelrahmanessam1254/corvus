import { useMemo, useState } from "react";
import { Eye, Gauge, Pencil, Plus, Trash2 } from "lucide-react";
import { api, type RateLimit } from "../api";
import { ErrorBox, PageHeader, RefreshError, Toolbar, useSubmit } from "../components/common";
import { ProxyHostDeleteDialog } from "../components/ProxyHostDeleteDialog";
import { Button } from "../components/ui/button";
import { Badge, Callout, Card, ComingSoon, EmptyState, TableSkeleton } from "../components/ui/display";
import { FormSection, IdField, Input, NumberInput, SearchInput, Select, Switch, SwitchRow, TagInput, fieldErr } from "../components/ui/form";
import { RowMenu, Sheet, SheetCancel, useDirty } from "../components/ui/overlay";
import { Table, THead, Td, Th, Tr } from "../components/ui/table";
import { useResource } from "../hooks/useResource";
import { SortTh } from "../components/hosts";
import { useCan } from "../lib/rbac";
import { sortRateLimits, type RateLimitSort } from "../lib/rateLimitSort";
import { toggleSort } from "../lib/sort";
import { useI18n } from "../i18n";

type Form = Omit<RateLimit, "id" | "hosts">;
const blank: Form = { name: "", requests_per_second: 10, requests_per_minute: 0, burst: 20, burst_mode: "nodelay", burst_delay: 0, max_connections: 0, status_code: 429, dry_run: false, exempt_cidrs: [], enabled: true };
const pick = (r: RateLimit): Form => ({ name: r.name, requests_per_second: r.requests_per_second, requests_per_minute: r.requests_per_minute ?? 0, burst: r.burst,
  burst_mode: r.burst_mode ?? "nodelay", burst_delay: r.burst_delay ?? 0, max_connections: r.max_connections, status_code: r.status_code, dry_run: r.dry_run, exempt_cidrs: r.exempt_cidrs ?? [], enabled: r.enabled });

// The only status codes the control plane accepts when a request is rate limited
// (control/internal/validate/validate.go — RateLimit). Keep this list in sync with that rule.
const STATUS_CODES: { code: number; label: string }[] = [
  { code: 429, label: "429 · Too Many Requests" },
  { code: 503, label: "503 · Service Unavailable" },
  { code: 403, label: "403 · Forbidden" },
];

export default function RateLimits() {
  const { t } = useI18n();
  const { can } = useCan();
  const ro = !can;
  const list = useResource<RateLimit[]>("/api/rate-limits", { poll: 20000 });
  const [q, setQ] = useState("");
  const [editing, setEditing] = useState<{ id: number | null; form: Form } | null>(null);
  const dirty = useDirty(editing && !ro ? editing.form : null);
  const [deleting, setDeleting] = useState<RateLimit | null>(null);
  const { busy, error, setError, run } = useSubmit();
  const row = useSubmit({ toastAll: true });

  const [sort, setSort] = useState<RateLimitSort | null>(null);
  const filtered = useMemo(() => {
    const rows = (list.data ?? []).filter((r) => r.name.toLowerCase().includes(q.trim().toLowerCase()));
    if (sort) rows.sort((a, b) => sortRateLimits(a, b, sort));
    return rows;
  }, [list.data, q, sort]);
  const onSort = (key: RateLimitSort["key"]) => setSort((cur) => toggleSort(cur, key));
  const open = (r?: RateLimit) => { setError(null); setEditing({ id: r?.id ?? null, form: r ? pick(r) : { ...blank } }); };
  const done = () => { list.reload(); window.dispatchEvent(new Event("corvus:refresh")); };

  const save = async () => {
    if (!editing || ro) return;
    const r = await run(() => (editing.id ? api.put(`/api/rate-limits/${editing.id}`, editing.form) : api.post("/api/rate-limits", editing.form)), { success: t("savedDeployed") });
    if (r !== undefined) { setEditing(null); done(); }
  };
  const toggle = async (r: RateLimit, enabled: boolean) => {
    const x = await row.run(() => api.put(`/api/rate-limits/${r.id}`, { ...pick(r), enabled }), { success: t("savedDeployed") });
    if (x !== undefined) done();
  };
  const remove = async () => {
    if (!deleting) return;
    const x = await row.run(() => api.del(`/api/rate-limits/${deleting.id}`), { success: t("deletedDeployed") });
    if (x !== undefined) done();
  };

  const f = editing?.form;
  const set = (p: Partial<Form>) => setEditing((e) => (e ? { ...e, form: { ...e.form, ...p } } : e));
  // The rate is entered once with its unit: per minute sets requests_per_minute (requests_per_second 0).
  const perMinute = !!f?.requests_per_minute;
  const rate = f ? (perMinute ? f.requests_per_minute ?? 0 : f.requests_per_second) : 0;
  const setRate = (v: number, minute = perMinute) => set(minute ? { requests_per_minute: v, requests_per_second: 0 } : { requests_per_second: v, requests_per_minute: 0 });

  return (
    <>
      <PageHeader title={t("navRateLimits")} description={t("rateLimitsDesc")}
        actions={can && !list.missing && <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addRateLimit")}</Button>} />
      <Card>
        {list.missing ? <ComingSoon icon={Gauge} /> : (<>
          <Toolbar><SearchInput className="w-full sm:w-64" value={q} onChange={setQ} placeholder={t("searchRateLimits")} /><span className="ml-auto text-xs text-fg-subtle num">{t("nItems", { n: filtered.length })}</span></Toolbar>
          <RefreshError res={list} className="m-3" />
          {list.loading ? <TableSkeleton cols={5} /> : list.error && !list.data ? <div className="p-4"><ErrorBox error={list.error} /></div> : !list.data?.length ? (
            <EmptyState icon={Gauge} title={t("noRateLimits")} description={t("noRateLimitsDesc")} action={can ? <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addRateLimit")}</Button> : undefined} />
          ) : !filtered.length ? <EmptyState icon={Gauge} title={t("noResults")} description={t("noResultsDesc")} /> : (
            <Table>
              <THead><tr><SortTh label={t("name")} k="name" sort={sort} onSort={onSort} /><SortTh label={t("rpsLimit")} k="rps" sort={sort} onSort={onSort} /><Th className="hidden md:table-cell">{t("burst")}</Th><Th className="hidden lg:table-cell">{t("maxConn")}</Th><Th className="hidden md:table-cell">{t("mode")}</Th><SortTh label={t("navHosts")} k="hosts" sort={sort} onSort={onSort} className="hidden sm:table-cell" /><Th>{t("status")}</Th><Th className="w-12"><span className="sr-only">{t("actions")}</span></Th></tr></THead>
              <tbody>
                {filtered.map((r) => (
                  <Tr key={r.id}>
                    <Td><button type="button" onClick={() => open(r)} className="block min-w-0 truncate text-left font-medium text-fg hover:text-brand">{r.name}</button>{r.exempt_cidrs?.length > 0 && <div className="text-xs text-fg-subtle">{t("exemptN", { n: r.exempt_cidrs.length })}</div>}</Td>
                    <Td className="num">{r.requests_per_minute || r.requests_per_second} <span className="text-xs text-fg-subtle">{r.requests_per_minute ? "r/m" : "r/s"}</span></Td>
                    <Td className="num hidden md:table-cell">{r.burst}</Td>
                    <Td className="num hidden lg:table-cell">{r.max_connections || <span className="text-fg-subtle">–</span>}</Td>
                    <Td className="hidden md:table-cell">{r.dry_run ? <Badge tone="info" icon={Eye}>{t("dryRunBadge")}</Badge> : <Badge tone="neutral">{t("enforcing", { code: r.status_code })}</Badge>}</Td>
                    <Td className="num hidden sm:table-cell">{r.hosts ?? "–"}</Td>
                    <Td><Switch checked={r.enabled} onCheckedChange={(v) => toggle(r, v)} label={`${r.name} ${t("enabled")}`} disabled={row.busy || !can} /></Td>
                    <Td className="text-right"><RowMenu label={t("actionsFor", { name: r.name })} items={[
                      { label: t("edit"), icon: Pencil, onSelect: () => open(r) },
                      { label: t("delete"), icon: Trash2, danger: true, separatorBefore: true, onSelect: () => setDeleting(r) },
                    ]} /></Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )}
        </>)}
      </Card>

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)} onSubmit={save} dirty={dirty} title={ro ? t("viewRateLimit") : editing?.id ? t("editRateLimit") : t("addRateLimit")} description={t("rateLimitSheetDesc")}
        footer={ro ? <Button onClick={() => setEditing(null)}>{t("close")}</Button> : <><SheetCancel /><Button type="submit" variant="primary" loading={busy}>{t("saveAndDeploy")}</Button></>}>
        {f && (<>
          {ro && <div className="px-6 pt-5"><Callout tone="neutral" icon={Eye}>{t("readOnlyNotice")}</Callout></div>}
          {error && <div className="px-6 pt-5"><ErrorBox error={error} /></div>}
          <fieldset disabled={ro} className="min-w-0">
            <FormSection title={t("secBasic")}>
              <IdField label={t("name")} required error={fieldErr(error, "name")}>{(id) => <Input id={id} value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="api-default" invalid={!!fieldErr(error, "name")} />}</IdField>
            </FormSection>
            <FormSection title={t("secThreshold")} description={t("secThresholdDesc")}>
              <div className="grid gap-4 sm:grid-cols-2">
                <IdField label={t("rlRate")} required hint={t("rlRateHint")} error={fieldErr(error, perMinute ? "requests_per_minute" : "requests_per_second")}>{(id) => <NumberInput id={id} min={1} value={rate} onChange={(v) => setRate(v)} suffix={perMinute ? "r/m" : "r/s"} />}</IdField>
                <IdField label={t("rlUnit")}>{(id) => <Select id={id} value={perMinute ? "m" : "s"} onChange={(e) => setRate(rate, e.target.value === "m")}><option value="s">{t("rlPerSecond")}</option><option value="m">{t("rlPerMinute")}</option></Select>}</IdField>
                <IdField label={t("burst")} hint={t("burstHint")} error={fieldErr(error, "burst")}>{(id) => <NumberInput id={id} min={0} value={f.burst} onChange={(v) => set({ burst: v })} />}</IdField>
                <IdField label={t("rlBurstMode")} hint={f.burst_mode === "delay" ? t("rlBurstDelayHint") : t("rlBurstNoDelayHint")} error={fieldErr(error, "burst_mode")}>{(id) => <Select id={id} value={f.burst_mode ?? "nodelay"} onChange={(e) => set({ burst_mode: e.target.value as "nodelay" | "delay" })}><option value="nodelay">{t("rlBurstNoDelay")}</option><option value="delay">{t("rlBurstDelay")}</option></Select>}</IdField>
                {f.burst_mode === "delay" && <IdField label={t("rlDelay")} hint={t("rlDelayHint")} error={fieldErr(error, "burst_delay")}>{(id) => <NumberInput id={id} min={0} max={f.burst} value={f.burst_delay ?? 0} onChange={(v) => set({ burst_delay: v })} />}</IdField>}
                <IdField label={t("maxConnPerIp")} hint={t("maxConnHint")} error={fieldErr(error, "max_connections")}>{(id) => <NumberInput id={id} min={0} value={f.max_connections} onChange={(v) => set({ max_connections: v })} />}</IdField>
                <IdField label={t("statusCode")} hint={t("statusCodeHint")} error={fieldErr(error, "status_code")}>{(id) => <Select id={id} value={String(f.status_code)} onChange={(e) => set({ status_code: Number(e.target.value) })}>{STATUS_CODES.map((s) => <option key={s.code} value={s.code}>{s.label}</option>)}</Select>}</IdField>
              </div>
            </FormSection>
            <FormSection title={t("secMode")}>
              <SwitchRow label={t("dryRun")} description={t("dryRunDesc")} checked={f.dry_run} onChange={(v) => set({ dry_run: v })} />
              {f.dry_run && <Callout tone="info" icon={Eye}>{t("dryRunNote")}</Callout>}
              <SwitchRow label={t("enabled")} checked={f.enabled} onChange={(v) => set({ enabled: v })} />
            </FormSection>
            <FormSection title={t("secExempt")} description={t("secExemptDesc")}>
              <IdField label={t("exemptCidrs")} error={fieldErr(error, "exempt_cidrs")}>
                {() => <TagInput label={t("exemptCidrs")} value={f.exempt_cidrs} onChange={(v) => set({ exempt_cidrs: v })} placeholder="10.0.0.0/8, 192.168.0.0/16" invalid={!!fieldErr(error, "exempt_cidrs")} disabled={ro} />}
              </IdField>
            </FormSection>
          </fieldset>
        </>)}
      </Sheet>

      {deleting && <ProxyHostDeleteDialog record={deleting} reference="rate_limit_id" title={t("deleteRateLimitTitle")} onClose={() => setDeleting(null)} onConfirm={remove} />}
    </>
  );
}
