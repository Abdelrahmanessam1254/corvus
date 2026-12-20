import { Link, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { Fragment, useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { Activity, AlertOctagon, Ban, BadgeCheck, Bot, Copy, Download, Gauge, Hourglass, ListFilter, LogIn, Puzzle, Radio, ScrollText, ServerCrash, TimerReset, type LucideIcon } from "lucide-react";
import { ApiError, getText, type EventKind, type HostTraffic, type LogLine, type PathTraffic, type Timeseries, type TrafficEvent, type TrafficSummary } from "../api";
import { ChartLegend, StackBar, TimeChart, type Series } from "../components/charts";
import { ErrorBox, PageHeader, RefreshError, Toolbar, useSubmit } from "../components/common";
import { Button } from "../components/ui/button";
import { Badge, Card, CardHeader, ComingSoon, EmptyState, Skeleton, TableSkeleton, type Tone } from "../components/ui/display";
import { Input, SearchInput, Segmented, Select, Switch } from "../components/ui/form";
import { RowButton, Table, THead, Td, Th, Tr, clickableRow } from "../components/ui/table";
import { TabPanel, Tabs } from "../components/ui/tabs";
import { useResource } from "../hooks/useResource";
import { useI18n, type Key } from "../i18n";
import { botVerdict } from "../lib/bots";
import { excParts, isRequestId } from "../lib/exceptions";
import { useCan } from "../lib/rbac";
import { pathMayBeCut, verdictOf, WHY_NONE, type Verdict } from "../lib/verdict";
import { SuggestSheet, idLabel } from "../components/ExceptionSuggest";
import { cn, copyText, download, fmtBytes, fmtClock, fmtCompact, fmtDateTime, fmtFixed, fmtMs, fmtNum, toMs } from "../lib/utils";

const RANGES = ["5m", "15m", "1h", "6h", "24h"] as const;
type Range = (typeof RANGES)[number];
type Tab = "overview" | "logs" | "events";

const statusTone = (s: number): Tone => (s >= 500 ? "danger" : s >= 400 ? "warn" : s >= 300 ? "info" : "ok");
const methodCls = "inline-block w-12 font-mono text-2xs font-semibold text-fg-muted";

function useDebounced<T>(v: T, ms = 350): T {
  const [d, setD] = useState(v);
  useEffect(() => { const id = setTimeout(() => setD(v), ms); return () => clearTimeout(id); }, [v, ms]);
  return d;
}

function Stat({ icon: Icon, label, value, sub, tone }: { icon: LucideIcon; label: string; value: ReactNode; sub?: ReactNode; tone?: "danger" | "warn" }) {
  return (
    <Card className="p-4">
      <div className="flex items-center justify-between text-xs font-medium text-fg-subtle"><span>{label}</span><Icon className="h-3.5 w-3.5 opacity-70" aria-hidden /></div>
      <div className={cn("num mt-2 text-xl font-semibold tracking-tight", tone === "danger" && "text-danger", tone === "warn" && "text-warn")}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-fg-subtle">{sub}</div>}
    </Card>
  );
}

export default function Traffic() {
  const { t } = useI18n();
  // Links (e.g. from an alert) may preselect ?tab=logs&range=1h&host=…&q=…
  const [params] = useSearchParams();
  const [range, setRange] = useState<Range>(() => (RANGES as readonly string[]).includes(params.get("range") ?? "") ? (params.get("range") as Range) : "15m");
  const [host, setHost] = useState(() => params.get("host") ?? "");
  const tabsId = useId();
  const [tab, setTab] = useState<Tab>(() => (params.get("tab") === "logs" || params.get("tab") === "events" ? params.get("tab") as Tab : "overview"));
  // the search of the request log: from the link, or from "Show requests" of an event
  const [logQ, setLogQ] = useState(() => params.get("q") ?? "");
  const [live, setLive] = useState(true);
  const poll = live ? 5000 : 0;
  const qs = `range=${range}${host ? `&host=${encodeURIComponent(host)}` : ""}`;

  const summary = useResource<TrafficSummary>(`/api/traffic/summary?${qs}`, { poll });
  const hostsRes = useResource<HostTraffic[]>(`/api/traffic/hosts?range=${range}`, { poll });

  if (summary.missing) {
    return (<><PageHeader title={t("navTraffic")} description={t("trafficDesc")} /><Card><ComingSoon icon={Activity} /></Card></>);
  }

  const listed = (hostsRes.data ?? []).map((h) => h.host);
  // the active filter stays visible even when that host had no traffic in this range
  const hostOptions = host && !listed.includes(host) ? [host, ...listed] : listed;
  return (
    <>
      <PageHeader title={t("navTraffic")} description={t("trafficDesc")} actions={
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-44"><Select aria-label={t("host")} value={host} onChange={(e) => setHost(e.target.value)} className="!h-8"><option value="">{t("allHosts")}</option>{hostOptions.map((h) => <option key={h} value={h}>{h}</option>)}</Select></div>
          <Segmented className="!w-auto" label={t("range")} value={range} onChange={setRange} options={RANGES.map((r) => ({ value: r, label: r }))} />
          <label className="flex items-center gap-2 rounded-lg border border-line bg-surface px-2.5 py-1.5 text-xs text-fg-muted shadow-card">
            <Radio className={cn("h-3.5 w-3.5", live ? "text-ok" : "text-fg-subtle")} aria-hidden />{t("live")}
            <Switch checked={live} onCheckedChange={setLive} label={t("live")} />
          </label>
        </div>} />

      <Tabs id={tabsId} label={t("trafficViews")} className="mb-4" value={tab} onChange={setTab}
        tabs={[{ key: "overview", label: t("tabOverview"), icon: Activity }, { key: "logs", label: t("tabLogs"), icon: ScrollText }, { key: "events", label: t("tabEvents"), icon: AlertOctagon }]} />

      <TabPanel id={tabsId} tab={tab}>
        {tab === "overview" && <Overview qs={qs} filtered={!!host} poll={poll} summary={summary.data} loading={summary.loading} error={summary.error} hosts={hostsRes.data} hostsLoading={hostsRes.loading} onHost={setHost} />}
        {tab === "logs" && <Logs key={logQ} qs={qs} poll={poll} initialQ={logQ} />}
        {tab === "events" && <Events qs={qs} poll={poll} onShow={(q) => { setLogQ(q); setTab("logs"); }} />}
      </TabPanel>
    </>
  );
}

function Overview({ qs, filtered, poll, summary, loading, error, hosts, hostsLoading, onHost }: {
  qs: string; filtered: boolean; poll: number; summary: TrafficSummary | null; loading: boolean; error: unknown; hosts: HostTraffic[] | null; hostsLoading: boolean; onHost: (h: string) => void;
}) {
  const { t } = useI18n();
  const ts = useResource<Timeseries>(`/api/traffic/timeseries?${qs}`, { poll });
  const paths = useResource<PathTraffic[]>(`/api/traffic/top-paths?${qs}`, { poll });
  const points = useMemo(() => ts.data?.points ?? [], [ts.data]);
  const step = ts.data?.step_s || 1;

  const statusSeries: Series[] = [
    { key: "s2xx", label: "2xx", color: "rgb(var(--chart-2))" }, { key: "s3xx", label: "3xx", color: "rgb(var(--chart-1))" },
    { key: "s4xx", label: "4xx", color: "rgb(var(--chart-3))" }, { key: "s5xx", label: "5xx", color: "rgb(var(--chart-4))" },
  ];
  const latSeries: Series[] = [
    { key: "p50", label: "p50", color: "rgb(var(--chart-2))" }, { key: "p95", label: "p95", color: "rgb(var(--chart-3))" }, { key: "p99", label: "p99", color: "rgb(var(--chart-4))" },
  ];
  const statusPts = useMemo(() => points.map((p) => ({ t: p.t, v: { s2xx: p.s2xx, s3xx: p.s3xx, s4xx: p.s4xx, s5xx: p.s5xx } })), [points]);
  const latPts = useMemo(() => points.map((p) => ({ t: p.t, v: { p50: p.p50, p95: p.p95, p99: p.p99 } })), [points]);
  const errPct = summary && summary.requests > 0 ? (summary.s5xx / summary.requests) * 100 : 0;

  return (
    <div className="space-y-5">
      {error && !summary ? <ErrorBox error={error} /> : <RefreshError res={{ data: summary, error }} />}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {loading || !summary ? Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-[88px] rounded-xl" />) : (<>
          <Stat icon={Activity} label={t("kpiRequests")} value={fmtCompact(summary.requests)} sub={`${fmtNum(summary.rps, 1)} req/s`} />
          <Stat icon={ServerCrash} label={t("kpiErrorRate")} value={`${fmtFixed(errPct, 2)}%`} tone={errPct >= 5 ? "danger" : errPct >= 1 ? "warn" : undefined} sub={`5xx ${fmtNum(summary.s5xx)} · 4xx ${fmtNum(summary.s4xx)}`} />
          <Stat icon={TimerReset} label="p95" value={fmtMs(summary.p95)} sub={`p50 ${fmtMs(summary.p50)} · p99 ${fmtMs(summary.p99)}`} />
          <Stat icon={Ban} label={t("kpiBlocked")} value={fmtCompact(summary.blocked)} sub={t("blockedHint")} tone={summary.blocked > 0 ? "warn" : undefined} />
          <Stat icon={Hourglass} label={t("queuedRequests")} value={fmtCompact(summary.queued)} sub={t("queuedHint")} />
          <Stat icon={Gauge} label={t("egress")} value={fmtBytes(summary.bytes_out)} sub={`${t("uniqueIps")} ${fmtCompact(summary.unique_ips)}`} />
        </>)}
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Card>
          <CardHeader icon={Activity} title={t("requestsByStatus")} description={t("perStep", { s: step })} actions={<ChartLegend series={statusSeries} />} />
          <div className="px-4 pb-4">{ts.loading ? <Skeleton className="h-[220px]" /> : <TimeChart label={t("requestsByStatus")} points={statusPts} series={statusSeries} format={fmtCompact} empty={t("noTrafficYet")} />}</div>
        </Card>
        <Card>
          <CardHeader icon={TimerReset} title={t("latency")} description={t("latencyDesc")} actions={<ChartLegend series={latSeries} />} />
          <div className="px-4 pb-4">{ts.loading ? <Skeleton className="h-[220px]" /> : <TimeChart label={t("latency")} mode="lines" points={latPts} series={latSeries} format={(n) => fmtMs(n)} empty={t("noTrafficYet")} />}</div>
        </Card>
      </div>

      <div className="grid gap-5 xl:grid-cols-5">
        <Card className="xl:col-span-3">
          <CardHeader icon={ListFilter} title={t("byHost")} />
          {hostsLoading ? <TableSkeleton cols={5} rows={4} /> : !hosts?.length ? <EmptyState icon={Activity} className="py-10" title={t("noTrafficYet")} description={t("noTrafficYetDesc")} /> : (
            <Table>
              <THead><tr><Th>{t("host")}</Th><Th className="text-right">{t("kpiRequests")}</Th><Th className="hidden text-right sm:table-cell">req/s</Th><Th className="text-right">{t("kpiErrorRate")}</Th><Th className="hidden text-right md:table-cell">p95</Th><Th className="hidden text-right lg:table-cell">{t("kpiBlocked")}</Th><Th className="hidden text-right lg:table-cell">{t("egress")}</Th></tr></THead>
              <tbody>
                {hosts.map((h) => {
                  const er = h.requests ? (h.s5xx / h.requests) * 100 : 0;
                  return (
                    <Tr key={h.host} {...clickableRow(() => onHost(h.host))}>
                      <Td className="font-medium"><RowButton onClick={() => onHost(h.host)} className="hover:underline">{h.host}</RowButton></Td>
                      <Td className="num text-right">{fmtNum(h.requests)}</Td>
                      <Td className="num hidden text-right text-fg-muted sm:table-cell">{fmtNum(h.rps, 1)}</Td>
                      <Td className={cn("num text-right", er >= 5 ? "text-danger" : er >= 1 ? "text-warn" : "text-fg-muted")}>{fmtFixed(er, 2)}%</Td>
                      <Td className="num hidden text-right text-fg-muted md:table-cell">{fmtMs(h.p95)}</Td>
                      <Td className="num hidden text-right text-fg-muted lg:table-cell">{fmtNum(h.blocked)}</Td>
                      <Td className="num hidden text-right text-fg-muted lg:table-cell">{fmtBytes(h.bytes_out)}</Td>
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </Card>
        <Card className="xl:col-span-2">
          <CardHeader icon={ScrollText} title={t("topPaths")} />
          {paths.loading ? <TableSkeleton cols={3} rows={4} /> : !paths.data?.length ? <EmptyState icon={ScrollText} className="py-10" title={t("noTrafficYet")} /> : (
            <ul className="divide-y divide-line">
              {paths.data.slice(0, 10).map((p) => {
                const max = Math.max(...paths.data!.map((x) => x.requests), 1);
                return (
                  <li key={`${p.host} ${p.path}`} className="relative px-4 py-2.5">
                    <div aria-hidden className="absolute inset-y-0 left-0 bg-brand/[0.06]" style={{ width: `${(p.requests / max) * 100}%` }} />
                    <div className="relative flex items-center justify-between gap-3">
                      <span className="min-w-0 truncate font-mono text-xs" title={filtered ? p.path : p.host + p.path}>{!filtered && <span className="text-fg-subtle">{p.host}</span>}{p.path}</span>
                      <span className="flex shrink-0 items-center gap-3 text-xs">
                        {p.errors > 0 && <span className="num text-danger">{fmtNum(p.errors)} err</span>}
                        <span className="num text-fg-subtle">{fmtMs(p.p95)}</span>
                        <span className="num w-14 text-right font-medium">{fmtCompact(p.requests)}</span>
                      </span>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
      </div>
      {summary && <StackBar parts={[
        { label: "2xx", value: summary.s2xx, color: "rgb(var(--chart-2))" }, { label: "3xx", value: summary.s3xx, color: "rgb(var(--chart-1))" },
        { label: "4xx", value: summary.s4xx, color: "rgb(var(--chart-3))" }, { label: "5xx", value: summary.s5xx, color: "rgb(var(--chart-4))" }]} />}
    </div>
  );
}

const STATUS_FILTERS = ["", "2xx", "3xx", "4xx", "5xx", "429"];

function Logs({ qs, poll, initialQ = "" }: { qs: string; poll: number; initialQ?: string }) {
  const { t, lang } = useI18n();
  const [status, setStatus] = useState("");
  const [q, setQ] = useState(initialQ);
  const [limit, setLimit] = useState(200);
  const [open, setOpen] = useState("");
  const [suggesting, setSuggesting] = useState<LogLine | null>(null);
  const dq = useDebounced(q);
  const filters = `${qs}${status ? `&status=${status}` : ""}${dq ? `&q=${encodeURIComponent(dq)}` : ""}`;
  const query = `${filters}&limit=${limit}`;
  const res = useResource<{ items: LogLine[] }>(`/api/traffic/logs?${query}`, { poll });
  const exp = useSubmit();
  // The export being downloaded: only its button spins, the others are disabled meanwhile.
  const [exporting, setExporting] = useState<"csv" | "json" | "combined" | null>(null);

  const doExport = async (format: "csv" | "json" | "combined") => {
    setExporting(format);
    try {
      const text = await exp.run(() => getText(`/api/traffic/logs?${filters}&limit=1000&format=${format}`), { deployed: false });
      const [ext, type] = format === "csv" ? ["csv", "text/csv"] : format === "json" ? ["json", "application/json"] : ["log", "text/plain"];
      if (text != null) download(`corvus-traffic-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.${ext}`, text, type);
    } finally {
      setExporting(null);
    }
  };
  // A request reference from a block or challenge page: when the recent log does not have
  // it, look in the stored request log of that day (the day field, default today).
  const rid = isRequestId(dq) ? dq.trim().toLowerCase() : "";
  const [refDay, setRefDay] = useState("");
  const recent = res.data?.items ?? [];
  const refT = refDay ? Math.floor(new Date(`${refDay}T12:00:00Z`).getTime() / 1000) : 0;
  const ref = useResource<{ item: LogLine; source: string }>(
    rid && res.data && !recent.length ? `/api/traffic/logs/ref/${rid}${refT > 0 ? `?t=${refT}` : ""}` : null);
  const items = recent.length || !rid ? recent : ref.data ? [ref.data.item] : [];
  const refTimeout = ref.error instanceof ApiError && ref.error.status === 504;

  return (
    <Card>
      <Toolbar>
        <SearchInput className="w-full sm:w-72" value={q} onChange={setQ} placeholder={t("searchLogs")} />
        <div className="w-32"><Select aria-label={t("status")} value={status} onChange={(e) => setStatus(e.target.value)} className="!h-8">{STATUS_FILTERS.map((s) => <option key={s} value={s}>{s || t("allStatus")}</option>)}</Select></div>
        <div className="w-28"><Select aria-label={t("rows")} value={limit} onChange={(e) => setLimit(Number(e.target.value))} className="!h-8">{[100, 200, 500, 1000].map((n) => <option key={n} value={n}>{t("lastN", { n })}</option>)}</Select></div>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs text-fg-subtle num">{t("nItems", { n: items.length })}</span>
          <Button size="sm" loading={exp.busy && exporting === "csv"} disabled={exp.busy} onClick={() => void doExport("csv")}><Download className="h-3.5 w-3.5" />CSV</Button>
          <Button size="sm" loading={exp.busy && exporting === "json"} disabled={exp.busy} onClick={() => void doExport("json")}><Download className="h-3.5 w-3.5" />JSON</Button>
          <Button size="sm" loading={exp.busy && exporting === "combined"} disabled={exp.busy} onClick={() => void doExport("combined")} title={t("combinedHint")}><Download className="h-3.5 w-3.5" />{t("combinedFormat")}</Button>
        </div>
      </Toolbar>
      <RefreshError res={res} className="m-3" />
      {rid && res.data && !recent.length && (
        <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2/50 px-4 py-2 text-xs text-fg-muted">
          <label className="inline-flex items-center gap-2">{t("logRefDay")}
            <Input type="date" className="!h-7 w-40" value={refDay} onChange={(e) => setRefDay(e.target.value)} />
          </label>
          <span role="status">{ref.loading ? t("logRefSearching") : ref.data ? t("logRefFound") : refTimeout ? t("logRefTimeout") : ref.missing ? t("logRefNotFound") : ""}</span>
        </div>
      )}
      {res.loading ? <TableSkeleton cols={6} rows={8} /> : res.error && !res.data ? <div className="p-4"><ErrorBox error={res.error} /></div> : !items.length ? (
        <EmptyState icon={ScrollText} title={t("noLogs")} description={t("noLogsDesc")} />
      ) : (
        <Table>
          <THead><tr><Th>{t("when")}</Th><Th>{t("request")}</Th><Th>{t("status")}</Th><Th className="hidden text-right sm:table-cell">{t("responseTime")}</Th><Th className="hidden text-right md:table-cell">{t("size")}</Th><Th className="hidden lg:table-cell">IP</Th><Th className="hidden xl:table-cell">{t("waitroom")}</Th></tr></THead>
          <tbody>
            {items.map((l, i) => {
              const id = `${l.ts}|${l.ip}|${l.method}|${l.path}`;
              const isOpen = open === id;
              return (
                <Fragment key={i}>
                  <Tr {...clickableRow(() => setOpen(isOpen ? "" : id))}>
                    <Td className="whitespace-nowrap font-mono text-xs text-fg-muted" title={fmtDateTime(toMs(l.ts), lang)}><RowButton expanded={isOpen} onClick={() => setOpen(isOpen ? "" : id)}>{fmtClock(toMs(l.ts))}<span className="sr-only"> {t("details")}</span></RowButton></Td>
                    <Td className="max-w-[28rem]"><div className="flex items-baseline gap-1"><span className={methodCls}>{l.method}</span><span className="truncate font-mono text-xs" title={l.path}>{l.path}</span></div><div className="text-xs text-fg-subtle">{l.host}{l.bot && <RowBot field={l.bot} />}</div></Td>
                    <Td><Badge tone={statusTone(l.status)}>{l.status}</Badge></Td>
                    <Td className={cn("num hidden text-right sm:table-cell", l.rt_ms > 1000 ? "text-warn" : "text-fg-muted")}>{fmtMs(l.rt_ms)}</Td>
                    <Td className="num hidden text-right text-fg-muted md:table-cell">{fmtBytes(l.bytes)}</Td>
                    <Td className="hidden font-mono text-xs text-fg-muted lg:table-cell">{l.ip}</Td>
                    <Td className="hidden text-xs xl:table-cell">{l.wr ? <Badge tone="brand">{l.wr}</Badge> : <span className="text-fg-subtle">–</span>}</Td>
                  </Tr>
                  {isOpen && (
                    <tr className="bg-surface-2/50">
                      <td colSpan={7} className="px-4 py-3">
                        <VerdictPanel line={l} onCreate={() => setSuggesting(l)} />
                        <dl className="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-[max-content_1fr]">
                          <LogField label={t("when")}>{fmtDateTime(toMs(l.ts), lang)}</LogField>
                          <LogField label={t("request")} copy={`${l.host}${l.path}`}>{l.method} {l.host}{l.path}</LogField>
                          <LogField label="IP" copy={l.ip}>{l.ip}</LogField>
                          {l.rid && <LogField label={t("logRid")} copy={l.rid}>{l.rid}</LogField>}
                          {l.wr && <LogField label={t("waitroom")}>{l.wr}</LogField>}
                          {(l.exploit ?? l.rule) && <LogField label={t("logExploit")}>{l.exploit ?? l.rule}</LogField>}
                          {l.body && <LogField label={t("logBody")}>{l.body}</LogField>}
                          {l.rl && <LogField label={t("logRateLimit")}>{l.rl}</LogField>}
                          {l.sec_rule && <LogField label={t("logSecRule")}>{l.sec_rule}</LogField>}
                          {l.ban && <LogField label={t("logBan")}>{l.ban}</LogField>}
                          {l.exc && <LogField label={t("logExc")}><ExcValue exc={l.exc} /></LogField>}
                          {botVerdict(l.bot) && <LogField label={t("logBot")}><BotValue field={l.bot!} /></LogField>}
                          <LogField label="User-Agent" copy={l.ua || undefined}>{l.ua || "–"}</LogField>
                          <LogField label={t("referrer")}>{l.ref || "–"}</LogField>
                          {l.utm_source && <LogField label="utm_source">{l.utm_source}</LogField>}
                          {l.utm_medium && <LogField label="utm_medium">{l.utm_medium}</LogField>}
                          {l.utm_campaign && <LogField label="utm_campaign">{l.utm_campaign}</LogField>}
                        </dl>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </Table>
      )}
      <SuggestSheet line={suggesting} onClose={() => setSuggesting(null)} />
    </Card>
  );
}

const verdictTone = (v: Verdict): Tone =>
  v.kind === "passed" ? "ok" : v.kind === "excepted" || v.kind === "backend" ? "neutral" : v.kind === "unknown" ? "neutral" : "danger";
const featureKinds: Verdict["kind"][] = ["challengeRule", "underAttack", "retry", "bot", "botChallenge", "ratelimit", "waitroom"];

/** What decided the request, in a sentence, and "Create exception…" when one can be
 * suggested (or why not). */
function VerdictPanel({ line, onCreate }: { line: LogLine; onCreate: () => void }) {
  const { t } = useI18n();
  const { can } = useCan();
  const v = verdictOf(line);
  const name = v.detection ? idLabel(t, v.detection) : "";
  const key = v.kind === "exploit" && v.where === "decoded" ? "vd_exploitDecoded" : v.kind === "signature" && v.where === "header" ? "vd_signatureHeader" : `vd_${v.kind}`;
  const refused = !["passed", "excepted", "backend", "unknown"].includes(v.kind);
  let why: ReactNode = null;
  if (refused && !v.suggestable && can) {
    if (v.kind === "rule") why = <>{t("vdNo_rule")} <Link className="text-brand underline-offset-2 hover:underline" to="/security-rules">{t("vdOpenRules")}</Link></>;
    else if (v.kind === "ban") why = <>{t("vdNo_ban")} <Link className="text-brand underline-offset-2 hover:underline" to="/bans">{t("vdOpenBans")}</Link></>;
    else if (v.kind === "evasion") why = t("vdNo_evasion");
    else if (featureKinds.includes(v.kind)) why = t("vdNo_feature");
    else if (v.detection && !line.rid) why = t("vdNo_rid");
    else if (v.detection && (line.path === "/" || !line.path)) why = t("vdNo_root");
    else if (v.detection && pathMayBeCut(line.path)) why = t("vdNo_path");
  }
  return (
    <section aria-label={t("vdTitle")} className="mb-3 flex flex-wrap items-start justify-between gap-3 rounded-lg border border-line bg-surface px-3 py-2.5">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={verdictTone(v)}>{t("vdTitle")}</Badge>
          <span className="text-sm text-fg">{t(key as Key, { name, rule: v.rule ?? "", why: line.why ?? "" })}</span>
        </div>
        {line.why && line.why !== WHY_NONE && <div className="font-mono text-2xs text-fg-subtle">{line.why}</div>}
        {why && <p className="text-xs text-fg-subtle">{why}</p>}
      </div>
      {can && v.suggestable && <Button size="sm" onClick={onCreate}>{t("vdCreate")}</Button>}
    </section>
  );
}

const BOT_TONE = { v: "ok", f: "danger", u: "neutral", p: "info" } as const;
const BOT_KEY = { v: "botV", f: "botF", u: "botU", p: "botP" } as const;

/** A verified or fake bot in the request row. */
function RowBot({ field }: { field: string }) {
  const { t } = useI18n();
  const b = botVerdict(field);
  if (!b || (b.verdict !== "v" && b.verdict !== "f")) return null;
  return <Badge icon={Bot} tone={BOT_TONE[b.verdict]} className="ml-1.5">{b.id} · {t(BOT_KEY[b.verdict])}</Badge>;
}

/** The verified-bot verdict of a log record ("<v|f|u|p>:<id>"). */
function BotValue({ field }: { field: string }) {
  const { t } = useI18n();
  const b = botVerdict(field);
  if (!b) return null;
  return <span>{b.id} <Badge tone={BOT_TONE[b.verdict]}>{t(BOT_KEY[b.verdict])}</Badge></span>;
}

/** The exceptions field of a log record: what was skipped and which exception or skip rule did it. */
function ExcValue({ exc }: { exc: string }) {
  const { t } = useI18n();
  const p = excParts(exc);
  const flags = p.flags.split("").filter(Boolean).map((f) => t(`excFlag_${f}` as Key));
  return (
    <span>
      {p.entries.map((e, i) => (
        <span key={i} className="mr-2 inline-block">
          {e.src.startsWith("r") ? <Link to="/security-rules" className="text-brand hover:underline">{t("logSecRule")} #{e.src.slice(1)}</Link>
            : <Link to="/security-exceptions" className="text-brand hover:underline">#{e.src}</Link>}
          {" "}{e.skip}
        </span>
      ))}
      {p.more > 0 && <span className="mr-2">+{p.more}</span>}
      {flags.length > 0 && <span className="text-fg-subtle">({flags.join(", ")})</span>}
    </span>
  );
}

function LogField({ label, children, copy }: { label: string; children: ReactNode; copy?: string }) {
  const { t } = useI18n();
  return (
    <>
      <dt className="text-fg-subtle">{label}</dt>
      <dd className="break-all font-mono text-fg-muted">
        {children}
        {copy && (
          <button type="button" aria-label={`${t("copy")}: ${label}`} title={t("copy")}
            onClick={async () => { if (await copyText(copy)) toast.success(t("copied")); else toast.error(t("copyFailed")); }}
            className="ml-1.5 inline-flex rounded p-0.5 align-middle text-fg-subtle hover:bg-surface-2 hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand">
            <Copy className="h-3.5 w-3.5" aria-hidden />
          </button>
        )}
      </dd>
    </>
  );
}

const eventMeta: Record<EventKind, { icon: LucideIcon; tone: Tone; key: Key }> = {
  blocked_rule: { icon: Ban, tone: "danger", key: "evBlockedRule" },
  blocked_body: { icon: Ban, tone: "danger", key: "evBlockedBody" },
  banned: { icon: Ban, tone: "danger", key: "evBanned" },
  exploit_detected: { icon: AlertOctagon, tone: "warn", key: "evExploitDetected" },
  body_detected: { icon: AlertOctagon, tone: "warn", key: "evBodyDetected" },
  rule_logged: { icon: Activity, tone: "info", key: "evRuleLogged" },
  rate_limit_dry_run: { icon: Gauge, tone: "info", key: "evRateLimitDryRun" },
  rate_limited: { icon: Gauge, tone: "warn", key: "evRateLimited" },
  blocked_exploit: { icon: Ban, tone: "danger", key: "evBlockedExploit" },
  server_error: { icon: ServerCrash, tone: "danger", key: "evServerError" },
  waitroom_queue: { icon: Hourglass, tone: "info", key: "evWaitroomQueue" },
  waitroom_fail: { icon: AlertOctagon, tone: "warn", key: "evWaitroomFail" },
  challenge_issued: { icon: Puzzle, tone: "info", key: "evChallengeIssued" },
  challenge_passed: { icon: BadgeCheck, tone: "ok", key: "evChallengePassed" },
  challenge_failed: { icon: Puzzle, tone: "warn", key: "evChallengeFailed" },
  login_required: { icon: LogIn, tone: "info", key: "evLoginRequired" },
  login_succeeded: { icon: BadgeCheck, tone: "ok", key: "evLoginSucceeded" },
  login_failed: { icon: LogIn, tone: "warn", key: "evLoginFailed" },
  login_limited: { icon: Ban, tone: "danger", key: "evLoginLimited" },
  login_totp: { icon: LogIn, tone: "info", key: "evLoginTotp" },
  login_enroll: { icon: LogIn, tone: "info", key: "evLoginEnroll" },
  blocked_bot: { icon: Ban, tone: "danger", key: "evBlockedBot" },
  bot_fake: { icon: Bot, tone: "warn", key: "evBotFake" },
  bot_verified_pass: { icon: BadgeCheck, tone: "ok", key: "evBotVerifiedPass" },
  bot_retry: { icon: Hourglass, tone: "info", key: "evBotRetry" },
};

function Events({ qs, poll, onShow }: { qs: string; poll: number; onShow: (q: string) => void }) {
  const { t, lang } = useI18n();
  const res = useResource<TrafficEvent[]>(`/api/traffic/events?${qs}`, { poll });
  const [kind, setKind] = useState<"" | EventKind>("");
  const items = (res.data ?? []).filter((e) => !kind || e.kind === kind);
  return (
    <Card>
      <Toolbar>
        <div className="w-52"><Select aria-label={t("eventType")} value={kind} onChange={(e) => setKind(e.target.value as "" | EventKind)} className="!h-8"><option value="">{t("allEvents")}</option>{(Object.keys(eventMeta) as EventKind[]).map((k) => <option key={k} value={k}>{t(eventMeta[k].key)}</option>)}</Select></div>
        <span className="ml-auto text-xs text-fg-subtle num">{t("nItems", { n: items.length })}</span>
      </Toolbar>
      <RefreshError res={res} className="m-3" />
      {res.loading ? <TableSkeleton cols={4} rows={6} /> : res.error && !res.data ? <div className="p-4"><ErrorBox error={res.error} /></div> : !items.length ? (
        <EmptyState icon={AlertOctagon} title={t("noEvents")} description={t("noEventsDesc")} />
      ) : (
        <ol className="relative px-4 py-4 before:absolute before:bottom-6 before:left-[31px] before:top-6 before:w-px before:bg-line">
          {items.map((e, i) => {
            const m = eventMeta[e.kind] ?? { icon: Activity, tone: "neutral" as Tone, key: "evServerError" as const };
            return (
              <li key={i} className="relative flex gap-3 py-2">
                <span className="relative z-10 grid h-8 w-8 shrink-0 place-items-center rounded-full border border-line bg-surface"><m.icon className={cn("h-3.5 w-3.5", m.tone === "danger" ? "text-danger" : m.tone === "warn" ? "text-warn" : "text-info")} aria-hidden /></span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2"><span className="text-sm font-medium">{eventMeta[e.kind] ? t(m.key) : e.kind}</span>{e.count > 1 && <Badge tone={m.tone}>×{fmtNum(e.count)}</Badge>}</div>
                  <div className="truncate text-xs text-fg-subtle">
                    <span className="font-mono">{e.host}{e.path}</span>{e.ip && <> · <span className="font-mono">{e.ip}</span></>}
                    {(e.path || e.ip) && <> · <button type="button" className="text-brand underline-offset-2 hover:underline" onClick={() => onShow(e.ip || e.path || "")}>{t("evShowRequests")}</button></>}
                  </div>
                </div>
                <time className="num shrink-0 pt-0.5 text-xs text-fg-subtle" dateTime={new Date(toMs(e.ts)).toISOString()}>{fmtDateTime(toMs(e.ts), lang)}</time>
              </li>
            );
          })}
        </ol>
      )}
    </Card>
  );
}
