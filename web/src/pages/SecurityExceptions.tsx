import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { AlertTriangle, ExternalLink, Eye, Pencil, Plus, ShieldOff, Trash2 } from "lucide-react";
import { ApiError, api, type IpList, type ProxyHost } from "../api";
import { ErrorBox, PageHeader, RefreshError, Toolbar, useSubmit } from "../components/common";
import { Button } from "../components/ui/button";
import { Badge, Callout, Card, CardHeader, ComingSoon, EmptyState, TableSkeleton, type Tone } from "../components/ui/display";
import { Field, FormSection, IdField, Input, SearchInput, Segmented, Select, SwitchRow, Switch, Textarea } from "../components/ui/form";
import { ChipToggles, MultiPicker } from "../components/ui/picker";
import { ConfirmDialog, RowMenu, Sheet, SheetCancel, Tip, useDirty } from "../components/ui/overlay";
import { Table, THead, Td, Th, Tr } from "../components/ui/table";
import { useResource } from "../hooks/useResource";
import { useCan } from "../lib/rbac";
import { useI18n, type Key, type TFn } from "../i18n";
import { METHODS, listName } from "../lib/rules";
import {
  EXC_LIMITS, SKIP_GROUPS, blankWhere, confirmRequired, detection, fromLocalInput, groupFromWhere, isEvasion, toLocalInput,
  hitState, warningsOf, whereErrors, whereFromGroup, type SecurityException, type WarnClass, type WhereForm,
} from "../lib/exceptions";
import { cn, fmtCompact, fmtDateTime, relTime } from "../lib/utils";
import { ExceptionHits } from "../components/ExceptionHits";
import { ConfirmWarnings } from "../components/ExceptionConfirm";
import { exceptionPrefill } from "../lib/scenarios";
import { ImpactPreview, idLabel } from "../components/ExceptionSuggest";
import type { inputFrom } from "../lib/suggest";

/** The label of a vocabulary id (exc_<id>), or the id itself when there is none (a signature of a newer bundle). */
export const skipLabel = idLabel;

const warnTone: Record<WarnClass, Tone> = { all_hosts: "info", capacity_hole: "warn", client_controlled: "warn", body_off: "warn" };

/** One line describing an exception: where it applies and what it skips. */
function sentence(t: TFn, e: Pick<SecurityException, "scope" | "host_ids" | "match" | "skips">, lists: IpList[] | null): string {
  const cond = (c: SecurityException["match"]["groups"][number][number]): string => {
    const v = (c.value ?? []).map((x) => (c.field === "ip.src" && x.startsWith("list:") ? listName(x, lists) : x)).join(", ");
    switch (c.field) {
      case "http.path_normalized":
        return t(c.operator === "matches" ? "excCondPathRegex" : c.operator === "eq" ? "excCondPathEq" : "excCondPathUnder", { v });
      case "http.method": return t("excCondMethod", { v });
      case "ip.src": return t(c.operator === "not_in" ? "excCondIpNotIn" : "excCondIpIn", { v });
      case "ip.country": return t("excCondCountry", { v });
      case "http.host": return t("excCondHost", { v });
      case "http.header": return t(c.operator === "eq" ? "excCondHeaderEq" : "excCondHeaderExists", { n: c.name ?? "", v });
      default: return `${c.field} ${c.operator} ${v}`;
    }
  };
  const where = e.match.groups.map((g) => g.map(cond).join(t("excAnd"))).join(t("excOr"));
  const skips = e.skips.map((s) => skipLabel(t, s)).join(", ");
  return e.scope === "all" ? t("excSentenceAll", { where, skips }) : t("excSentenceHosts", { hosts: e.host_ids.length, where, skips });
}

interface Form {
  name: string; reason: string; enabled: boolean; scope: "all" | "hosts"; host_ids: number[];
  where: WhereForm | null; // null: several groups, kept as they are (groups)
  groups: SecurityException["match"]["groups"];
  skips: string[]; expires: string; review: string;
  /** Where a new exception came from ({kind:"suggest",ref}); unset: manual. */
  origin?: { kind: string; ref?: string };
}
const blank: Form = { name: "", reason: "", enabled: true, scope: "hosts", host_ids: [], where: { ...blankWhere }, groups: [], skips: [], expires: "", review: "" };
const formOf = (e: SecurityException): Form => {
  const groups = e.match?.groups ?? [];
  const where = groups.length === 1 ? whereFromGroup(groups[0]) : null;
  return {
    name: e.name, reason: e.reason, enabled: e.enabled, scope: e.scope, host_ids: e.host_ids ?? [], where, groups,
    skips: e.skips ?? [], expires: toLocalInput(e.expires_at), review: toLocalInput(e.review_at),
  };
};
const matchOf = (f: Form) => ({ groups: f.where ? [groupFromWhere(f.where)] : f.groups });
const bodyOf = (f: Form, confirm: WarnClass[]) => ({
  name: f.name.trim(), reason: f.reason.trim(), enabled: f.enabled, scope: f.scope, host_ids: f.scope === "hosts" ? f.host_ids : [],
  match: matchOf(f), skips: f.skips, expires_at: fromLocalInput(f.expires), review_at: fromLocalInput(f.review), confirm,
  ...(f.origin ? { origin: f.origin } : {}),
});

/** The draft "Open in editor" of a suggestion hands over (navigation state). */
type Draft = ReturnType<typeof inputFrom>;
const isDraft = (v: unknown): v is Draft =>
  !!v && typeof v === "object" && Array.isArray((v as Draft).skips) && Array.isArray((v as Draft).match?.groups);
const formOfDraft = (d: Draft): Form => {
  const groups = d.match.groups;
  return {
    ...blank, name: d.name, reason: d.reason, scope: d.scope, host_ids: d.host_ids, groups,
    where: groups.length === 1 ? whereFromGroup(groups[0]) : null, skips: d.skips,
    review: toLocalInput(d.review_at), origin: d.origin,
  };
};

export default function SecurityExceptions() {
  const { t } = useI18n();
  const { can } = useCan();
  const list = useResource<SecurityException[]>("/api/security-exceptions", { poll: 30000 });
  const lists = useResource<IpList[]>("/api/ip-lists");
  const hosts = useResource<ProxyHost[]>("/api/proxy-hosts");
  const [editing, setEditing] = useState<Editing | null>(null);
  const count = list.data?.length ?? 0;
  const open = (e?: SecurityException) => setEditing({ id: e?.id ?? null, form: e ? formOf(e) : { ...blank, where: { ...blankWhere } }, tried: false });
  // "Add exception" from elsewhere (a behaviour scenario sample): ?skip=<id>&ip=<client>
  const location = useLocation();
  const navigate = useNavigate();
  useEffect(() => {
    const pre = exceptionPrefill(location.search, (id) => !!detection(id)?.skippable);
    // a suggestion continued in the editor (Traffic → Create exception… → Open in editor)
    const draft = (location.state as { exceptionDraft?: unknown } | null)?.exceptionDraft;
    if (isDraft(draft)) {
      if (can) setEditing({ id: null, form: formOfDraft(draft), tried: false });
      navigate(location.pathname + location.search, { replace: true, state: null });
      return;
    }
    if (!pre) return;
    if (can) setEditing({ id: null, form: { ...blank, skips: [pre.skip], where: { ...blankWhere, ips: pre.ip } }, tried: false });
    navigate(location.pathname, { replace: true });
  }, [location.search, location.pathname, location.state, navigate, can]);

  return (
    <>
      <PageHeader title={t("navExceptions")} description={t("excDesc")}
        actions={can && !list.missing && (count >= EXC_LIMITS.total
          ? <Tip label={t("excLimitReached", { n: EXC_LIMITS.total })}><span><Button variant="primary" disabled><Plus className="h-4 w-4" />{t("excAdd")}</Button></span></Tip>
          : <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("excAdd")}</Button>)} />
      <div className="space-y-4">
        <ExceptionList list={list} lists={lists.data} hosts={hosts.data} onEdit={open} />
        <OtherExemptions />
      </div>
      <ExceptionSheet editing={editing} setEditing={setEditing} lists={lists.data} hosts={hosts.data}
        onSaved={() => { list.reload(); window.dispatchEvent(new Event("corvus:refresh")); }} />
    </>
  );
}

function ExceptionList({ list, lists, hosts, onEdit }: {
  list: ReturnType<typeof useResource<SecurityException[]>>; lists: IpList[] | null; hosts: ProxyHost[] | null; onEdit: (e: SecurityException) => void;
}) {
  const { t, lang } = useI18n();
  const { can } = useCan();
  const [q, setQ] = useState("");
  const [deleting, setDeleting] = useState<SecurityException | null>(null);
  const row = useSubmit({ toastAll: true });
  const hostName = (id: number) => hosts?.find((h) => h.id === id)?.domains[0] ?? `#${id}`;
  const s = q.trim().toLowerCase();
  const all = useMemo(() => list.data ?? [], [list.data]);
  const shown = useMemo(() => (s ? all.filter((e) => `${e.name} ${e.reason} ${e.skips.join(" ")}`.toLowerCase().includes(s)) : all), [all, s]);
  const done = () => { list.reload(); window.dispatchEvent(new Event("corvus:refresh")); };

  // enabling asks again for the warnings the exception carries (corvus-control checks them)
  const [enabling, setEnabling] = useState<SecurityException | null>(null);
  const patch = async (e: SecurityException, enabled: boolean, confirm: WarnClass[]) => {
    const x = await row.run(() => api.patch(`/api/security-exceptions/${e.id}`, enabled ? { enabled, confirm } : { enabled }), { success: t("savedDeployed") });
    if (x !== undefined) done();
  };
  const toggle = (e: SecurityException, enabled: boolean) => {
    if (enabled && e.warnings?.length) setEnabling(e);
    else void patch(e, enabled, []);
  };
  const remove = async () => {
    if (!deleting) return;
    const x = await row.run(() => api.del(`/api/security-exceptions/${deleting.id}`), { success: t("deletedDeployed") });
    if (x !== undefined) done();
  };

  if (list.missing) return <Card><ComingSoon icon={ShieldOff} /></Card>;
  return (
    <Card>
      <Toolbar>
        <SearchInput className="w-full sm:w-64" value={q} onChange={setQ} placeholder={t("excSearch")} />
        <span className="ml-auto text-xs text-fg-subtle num">{t("nOfMax", { n: all.length, max: EXC_LIMITS.total })}</span>
      </Toolbar>
      <RefreshError res={list} className="m-3" />
      {list.loading ? <TableSkeleton cols={6} /> : list.error && !list.data ? <div className="p-4"><ErrorBox error={list.error} /></div> : !all.length ? (
        <EmptyState icon={ShieldOff} title={t("excNone")} description={t("excNoneDesc")} />
      ) : !shown.length ? <EmptyState icon={ShieldOff} title={t("noResults")} description={t("noResultsDesc")} /> : (
        <Table>
          <THead><tr>
            <Th>{t("name")}</Th><Th className="hidden lg:table-cell">{t("excWhere")}</Th><Th className="hidden md:table-cell">{t("excBadges")}</Th><Th className="hidden md:table-cell">{t("excHits")}</Th>
            <Th className="hidden sm:table-cell">{t("excExpires")}</Th><Th>{t("status")}</Th><Th className="w-12"><span className="sr-only">{t("actions")}</span></Th>
          </tr></THead>
          <tbody>
            {shown.map((e) => {
              const review = e.review_at && new Date(e.review_at).getTime() <= Date.now();
              const hits = hitState(e);
              return (
                <Tr key={e.id} className={cn(!e.enabled && "text-fg-muted")}>
                  <Td className="max-w-[28rem]">
                    <button type="button" onClick={() => onEdit(e)} className="block max-w-full truncate text-left font-medium text-fg hover:text-brand">{e.name}</button>
                    <div className="text-xs text-fg-muted">{sentence(t, e, lists)}</div>
                    <div className="truncate text-xs text-fg-subtle" title={e.reason}>{e.reason}</div>
                  </Td>
                  <Td className="hidden max-w-[14rem] lg:table-cell">
                    {e.scope === "all" ? <span className="text-xs text-fg-muted">{t("excHostsAll")}</span> : (
                      <Tip label={e.host_ids.map(hostName).join(", ") || t("excNoHostsDesc")}>
                        <span className="block truncate text-xs" tabIndex={0}>{e.host_ids.slice(0, 2).map(hostName).join(", ") || "–"}{e.host_ids.length > 2 && <span className="text-fg-subtle"> +{e.host_ids.length - 2}</span>}</span>
                      </Tip>
                    )}
                  </Td>
                  <Td className="hidden md:table-cell">
                    <div className="flex flex-wrap gap-1">
                      {(e.warnings ?? []).map((w) => <Badge key={w} tone={warnTone[w]}>{t(`badge_${w}` as Key)}</Badge>)}
                      {e.expired && <Badge tone="neutral">{t("excExpired")}</Badge>}
                      {e.orphaned && <Badge tone="danger">{t("excNoHosts")}</Badge>}
                      {review && <Badge tone="info">{t("excReviewDue")}</Badge>}
                      {e.stale && <Tip label={t("excStaleDesc", { n: 30 })}><span tabIndex={0} className="inline-flex"><Badge tone="neutral">{t("excStale")}</Badge></span></Tip>}
                    </div>
                  </Td>
                  <Td className="hidden whitespace-nowrap md:table-cell">
                    {hits === "off" ? <Tip label={t("excHitsOffDesc")}><span tabIndex={0} className="text-xs text-fg-subtle">{t("excHitsOff")}</span></Tip> : (<>
                      <div className="num text-sm">{fmtCompact(e.hits_24h ?? 0)}</div>
                      <div className="text-2xs text-fg-subtle" title={e.last_hit_at ? fmtDateTime(e.last_hit_at, lang) : undefined}>
                        {hits === "hits" && e.last_hit_at ? t("excLastHit", { when: relTime(e.last_hit_at, lang) }) : t("excNeverHit")}
                      </div>
                    </>)}
                  </Td>
                  <Td className="hidden whitespace-nowrap text-xs sm:table-cell">
                    {e.expires_at ? <span title={fmtDateTime(e.expires_at, lang)}>{relTime(e.expires_at, lang)}</span> : <span className="text-fg-subtle">–</span>}
                  </Td>
                  <Td><Switch checked={e.enabled} onCheckedChange={(v) => toggle(e, v)} label={`${e.name} ${t("enabled")}`} disabled={row.busy || !can} /></Td>
                  <Td className="text-right"><RowMenu label={t("actionsFor", { name: e.name })} items={[
                    { label: can ? t("edit") : t("excView"), icon: can ? Pencil : Eye, onSelect: () => onEdit(e) },
                    ...(can ? [{ label: t("delete"), icon: Trash2, danger: true, separatorBefore: true, onSelect: () => setDeleting(e) }] : []),
                  ]} /></Td>
                </Tr>
              );
            })}
          </tbody>
        </Table>
      )}
      <ConfirmWarnings classes={enabling ? (enabling.warnings as WarnClass[]) : null} onCancel={() => setEnabling(null)}
        onConfirm={async (c) => { const e = enabling; setEnabling(null); if (e) await patch(e, true, c); }} />
      <ConfirmDialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)} title={t("excDeleteTitle")} description={t("confirmDelete")} confirmLabel={t("delete")} onConfirm={remove}>
        {deleting && <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm font-medium">{deleting.name}</div>}
      </ConfirmDialog>
    </Card>
  );
}

/** Where else Corvus can be told to leave a check out (read-only links). */
function OtherExemptions() {
  const { t } = useI18n();
  const items: { to: string; title: Key; desc: Key }[] = [
    { to: "/security-rules", title: "excOtherSkipRules", desc: "excOtherSkipRulesDesc" },
    { to: "/proxy-hosts", title: "excOtherExploitExempt", desc: "excOtherExploitExemptDesc" },
    { to: "/bans", title: "excOtherAutoban", desc: "excOtherAutobanDesc" },
    { to: "/rate-limits", title: "excOtherRateLimit", desc: "excOtherRateLimitDesc" },
    { to: "/proxy-hosts", title: "excOtherHostSettings", desc: "excOtherHostSettingsDesc" },
  ];
  return (
    <Card>
      <CardHeader icon={ShieldOff} title={t("excOther")} description={t("excOtherDesc")} />
      <ul className="divide-y divide-line px-4 pb-2">
        {items.map((i) => (
          <li key={i.title} className="flex items-start gap-3 py-2.5">
            <div className="min-w-0 flex-1">
              <Link to={i.to} className="inline-flex items-center gap-1 text-sm font-medium text-brand hover:underline">{t(i.title)}<ExternalLink className="h-3 w-3" aria-hidden /></Link>
              <p className="text-xs text-fg-subtle">{t(i.desc)}</p>
            </div>
          </li>
        ))}
      </ul>
    </Card>
  );
}

interface Editing { id: number | null; form: Form; tried: boolean }
function ExceptionSheet({ editing, setEditing, lists, hosts, onSaved }: {
  editing: Editing | null; setEditing: (f: (e: Editing | null) => Editing | null) => void; lists: IpList[] | null; hosts: ProxyHost[] | null; onSaved: () => void;
}) {
  const { t } = useI18n();
  const { can } = useCan();
  const { busy, error, setError, run } = useSubmit();
  const dirty = useDirty(editing?.form);
  const [confirming, setConfirming] = useState<WarnClass[] | null>(null);
  const ro = !can;
  const f = editing?.form;
  const set = (p: Partial<Form>) => setEditing((e) => (e ? { ...e, form: { ...e.form, ...p } } : e));
  const setWhere = (p: Partial<WhereForm>) => setEditing((e) => (e && e.form.where ? { ...e, form: { ...e.form, where: { ...e.form.where, ...p } } } : e));
  const w = f?.where;

  const errs: Record<string, string> = {};
  if (f) {
    if (!f.name.trim()) errs.name = t("fieldRequired");
    if (!f.reason.trim()) errs.reason = t("excReasonRequired");
    if (f.scope === "hosts" && !f.host_ids.length) errs.host_ids = t("fieldRequired");
    if (!f.skips.length) errs.skips = t("excSkipsRequired");
    if (w) {
      const we = whereErrors(w);
      if (we.path) errs.path = t("excPathErr");
      if (we.regex) errs.regex = t("excRegexErr");
      if (we.match) errs.match = t("excMatchRequired");
    }
  }
  const shownErrs = editing?.tried ? errs : {};
  const serverFields = error instanceof ApiError ? error.fields : [];
  const serverErr = (field: string) => serverFields.find((x) => x.field === field || x.field.startsWith(field + "."))?.message;

  const send = async (confirm: WarnClass[]) => {
    if (!editing || !f) return;
    const body = bodyOf(f, confirm);
    const r = await run(() => (editing.id ? api.put(`/api/security-exceptions/${editing.id}`, body) : api.post("/api/security-exceptions", body)), { success: t("savedDeployed"), silentError: true });
    if (r !== undefined) { setEditing(() => null); onSaved(); return; }
  };
  const save = async () => {
    if (!editing || !f || ro) return;
    if (Object.keys(errs).length) { setEditing((e) => (e ? { ...e, tried: true } : e)); return; }
    const warn = warningsOf({ scope: f.scope, skips: f.skips, match: matchOf(f) });
    if (warn.length) { setConfirming(warn); return; }
    await send([]);
  };
  // corvus-control asked for a confirmation the console did not know about: ask now
  const asked = error instanceof ApiError ? confirmRequired(error.fields) : [];

  const hostOpts = useMemo(() => (hosts ?? []).map((h) => ({ value: String(h.id), label: h.domains[0] ?? `#${h.id}` })), [hosts]);
  const listOpts = useMemo(() => (lists ?? []).filter((l) => (l.kind ?? "ip") === "ip").map((l) => ({ value: String(l.id), label: l.name })), [lists]);
  const toggleSkip = (id: string, on: boolean) => f && set({ skips: on ? [...f.skips, id] : f.skips.filter((x) => x !== id) });

  return (
    <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(() => null)} onSubmit={save} width="max-w-[46rem]" dirty={dirty} error={error}
      title={ro ? t("excView") : editing?.id ? t("excEdit") : t("excAdd")} description={t("excDesc")}
      footer={ro ? <Button onClick={() => setEditing(() => null)}>{t("close")}</Button>
        : <><SheetCancel /><Button type="submit" variant="primary" loading={busy}>{t("saveAndDeploy")}</Button></>}>
      {editing && f && (<>
        {ro && <div className="px-6 pt-5"><Callout tone="neutral" icon={Eye}>{t("readOnlyNotice")}</Callout></div>}
        {error != null && !asked.length && <div className="px-6 pt-5"><ErrorBox error={error} /></div>}
        {editing.tried && Object.keys(errs).length > 0 && <div className="px-6 pt-5"><Callout tone="danger" icon={AlertTriangle} title={t("validationFailed")}>{t("fixHighlighted")}</Callout></div>}

        {editing.id != null && <ExceptionHits id={editing.id} />}

        <FormSection title={t("excStepWhere")} description={t("excStepWhereDesc")}>
          <IdField label={t("name")} required error={shownErrs.name ?? serverErr("name")}>
            {(id) => <Input id={id} value={f.name} disabled={ro} maxLength={EXC_LIMITS.name} onChange={(e) => set({ name: e.target.value })} invalid={!!shownErrs.name} />}
          </IdField>
          <Segmented<"all" | "hosts"> label={t("scope")} value={f.scope} onChange={(v) => !ro && set({ scope: v })}
            options={[{ value: "hosts", label: t("excHostsSome"), disabled: ro }, { value: "all", label: t("excHostsAll"), disabled: ro }]} />
          {f.scope === "hosts" && (
            <Field label={t("navHosts")} required error={shownErrs.host_ids ?? serverErr("host_ids")}>
              <MultiPicker label={t("navHosts")} options={hostOpts} value={f.host_ids.map(String)} disabled={ro} invalid={!!shownErrs.host_ids} placeholder={t("searchHosts")}
                onChange={(v) => set({ host_ids: v.map(Number) })} />
            </Field>
          )}
          {!w ? <Callout tone="neutral">{t("excManyGroups")}</Callout> : (<>
            {shownErrs.match && <p role="alert" className="text-xs text-danger">{shownErrs.match}</p>}
            {serverErr("match") && <p role="alert" className="text-xs text-danger">{serverErr("match")}</p>}
            <Field label={t("excPath")} hint={t("excPathHint")} error={shownErrs.path}>
              <div className="flex gap-2">
                <div className="w-36"><Select aria-label={t("excPath")} value={w.pathOp} disabled={ro} onChange={(e) => setWhere({ pathOp: e.target.value as WhereForm["pathOp"] })}>
                  <option value="under">{t("excPathUnder")}</option><option value="eq">{t("excPathEq")}</option><option value="">–</option>
                </Select></div>
                <Input className="font-mono" aria-label={t("excPath")} value={w.path} disabled={ro || !w.pathOp} placeholder="/api" onChange={(e) => setWhere({ path: e.target.value })} invalid={!!shownErrs.path} />
              </div>
            </Field>
            <Field label={t("excMethods")}>
              <ChipToggles label={t("excMethods")} options={METHODS} value={w.methods} disabled={ro} onChange={(v) => setWhere({ methods: v })} />
            </Field>
            <Field label={t("excIps")} hint={t("excIpsHint")}>
              <div className="space-y-2">
                <Segmented<"in" | "not_in"> label={t("excIps")} value={w.ipOp} onChange={(v) => !ro && setWhere({ ipOp: v })}
                  options={[{ value: "in", label: t("excIpIn"), disabled: ro }, { value: "not_in", label: t("excIpNotIn"), disabled: ro }]} />
                <Textarea aria-label={t("excIps")} rows={2} className="font-mono" value={w.ips} disabled={ro} placeholder="192.0.2.0/24" onChange={(e) => setWhere({ ips: e.target.value })} />
                {listOpts.length > 0 && <MultiPicker label={t("excIpLists")} options={listOpts} value={w.lists.map(String)} disabled={ro} placeholder={t("excIpLists")} onChange={(v) => setWhere({ lists: v.map(Number) })} />}
              </div>
            </Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <IdField label={t("excCountries")} hint={t("excCountriesHint")}>
                {(id) => <Input id={id} className="font-mono" value={w.countries} disabled={ro} placeholder="KR, JP" onChange={(e) => setWhere({ countries: e.target.value })} />}
              </IdField>
              <IdField label={t("excHostNames")} hint={t("excHostNamesHint")}>
                {(id) => <Input id={id} className="font-mono" value={w.hosts} disabled={ro} placeholder="api.example.com" onChange={(e) => setWhere({ hosts: e.target.value })} />}
              </IdField>
            </div>
            <details className="rounded-lg border border-line px-3 py-2" open={!!(w.regex || w.headerName)}>
              <summary className="cursor-pointer text-sm font-semibold text-fg">{t("excAdvanced")}</summary>
              <div className="mt-3 space-y-4">
                <IdField label={t("excRegex")} hint={t("excRegexHint")} error={shownErrs.regex}>
                  {(id) => <Input id={id} className="font-mono" value={w.regex} disabled={ro} placeholder="^/v[0-9]+/hooks/" onChange={(e) => setWhere({ regex: e.target.value })} invalid={!!shownErrs.regex} />}
                </IdField>
                <Field label={t("excHeader")} hint={t("excHeaderHint")}>
                  <div className="grid gap-2 sm:grid-cols-[1fr_8rem_1fr]">
                    <Input aria-label={t("excHeader")} className="font-mono" value={w.headerName} disabled={ro} placeholder="X-Webhook-Token" onChange={(e) => setWhere({ headerName: e.target.value })} />
                    <Select aria-label={t("excHeaderOp")} value={w.headerOp} disabled={ro} onChange={(e) => setWhere({ headerOp: e.target.value as WhereForm["headerOp"] })}>
                      <option value="exists">{t("excHeaderExists")}</option><option value="eq">{t("excHeaderEq")}</option>
                    </Select>
                    {w.headerOp === "eq" && <Input aria-label={t("excHeaderValue")} className="font-mono" value={w.headerValue} disabled={ro} onChange={(e) => setWhere({ headerValue: e.target.value })} />}
                  </div>
                </Field>
              </div>
            </details>
          </>)}
        </FormSection>

        <FormSection title={t("excStepWhat")} description={t("excStepWhatDesc")}>
          {(shownErrs.skips ?? serverErr("skips")) && <p role="alert" className="text-xs text-danger">{shownErrs.skips ?? serverErr("skips")}</p>}
          {SKIP_GROUPS.map((g) => (
            <fieldset key={g.key} className="space-y-1.5">
              <legend className="text-xs font-semibold text-fg-muted">{t(`excGroup_${g.key}` as Key)}</legend>
              <div className="grid gap-1.5 sm:grid-cols-2">
                {g.ids.map((id) => {
                  const never = isEvasion(id);
                  const warn = detection(id)?.warn;
                  return (
                    <label key={id} className={cn("flex items-start gap-2 text-sm", never ? "cursor-not-allowed opacity-60" : "cursor-pointer")}>
                      <input type="checkbox" className="mt-0.5 h-4 w-4 accent-[rgb(var(--brand-solid))]" disabled={ro || never} checked={!never && f.skips.includes(id)}
                        onChange={(e) => toggleSkip(id, e.target.checked)} />
                      <span>
                        <span className="text-fg">{skipLabel(t, id)}</span>
                        <span className="ml-1 font-mono text-2xs text-fg-subtle">{id}</span>
                        {warn && !never && <Badge tone={warnTone[warn]} className="ml-1">{t(`badge_${warn}` as Key)}</Badge>}
                      </span>
                    </label>
                  );
                })}
              </div>
              {g.key === "evasion" && <p className="text-xs text-fg-subtle">{t("excEvasionNote")}</p>}
            </fieldset>
          ))}
          {!ro && f.skips.length > 0 && !errs.path && !errs.regex && !errs.match && (f.scope === "all" || f.host_ids.length > 0) && (
            <ImpactPreview body={{ ...bodyOf(f, []), name: f.name.trim() || "preview", reason: f.reason.trim() || "preview" }} />
          )}
        </FormSection>

        <FormSection title={t("excStepWhy")}>
          <IdField label={t("excReason")} required hint={t("excReasonHint")} error={shownErrs.reason ?? serverErr("reason")}>
            {(id) => <Textarea id={id} rows={2} value={f.reason} disabled={ro} maxLength={EXC_LIMITS.reason} onChange={(e) => set({ reason: e.target.value })} invalid={!!shownErrs.reason} />}
          </IdField>
          <div className="grid gap-4 sm:grid-cols-2">
            <IdField label={t("excExpires")} hint={t("excExpiresHint")} error={serverErr("expires_at")}>
              {(id) => <Input id={id} type="datetime-local" value={f.expires} disabled={ro} onChange={(e) => set({ expires: e.target.value })} />}
            </IdField>
            <IdField label={t("excReview")} hint={t("excReviewHint")} error={serverErr("review_at")}>
              {(id) => <Input id={id} type="datetime-local" value={f.review} disabled={ro} onChange={(e) => set({ review: e.target.value })} />}
            </IdField>
          </div>
          <SwitchRow label={t("enabled")} description={t("excEnabledDesc")} checked={f.enabled} disabled={ro} onChange={(v) => set({ enabled: v })} />
        </FormSection>
      </>)}
      <ConfirmWarnings classes={confirming ?? (asked.length ? asked : null)} onCancel={() => { setConfirming(null); setError(null); }}
        onConfirm={async (c) => {
          setConfirming(null);
          // what the console computed and what corvus-control asked for
          const all = f ? warningsOf({ scope: f.scope, skips: f.skips, match: matchOf(f) }) : [];
          await send([...new Set([...all, ...c])]);
        }} />
    </Sheet>
  );
}
