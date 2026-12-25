import { Fragment, useEffect, useId, useMemo, useState } from "react";
import { Activity, AlertTriangle, Ban, Bell, BellRing, Check, ChevronDown, FlaskConical, Hash, MessageSquare, MessagesSquare, Pencil, Plus, Save, Send, Trash2, Search, Users, Webhook, X, type LucideIcon } from "lucide-react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import {
  api, type AlertActive, type AlertChannel, type AlertHistoryItem, type AlertKind, type AlertRuleCfg, type AlertRuleInfo, type AlertSettings, type AlertSeverity,
} from "../api";
import { ErrorBox, PageHeader, Toolbar, useSubmit } from "../components/common";
import { ErrorHint, useErrorToast, useHintToast } from "../components/ErrorHint";
import { Button, buttonClass } from "../components/ui/button";
import { Badge, Callout, Card, CardHeader, ComingSoon, EmptyState, Skeleton, TableSkeleton, type Tone } from "../components/ui/display";
import { Field, FormSection, IdField, Input, NumberInput, SearchInput, Segmented, Select, Switch, SwitchRow, fieldErr, radioKeys } from "../components/ui/form";
import { ConfirmDialog, RowMenu, Sheet, SheetCancel, Tip, tipTrigger, useDirty } from "../components/ui/overlay";
import { RowButton, Table, THead, Td, Th, Tr, clickableRow } from "../components/ui/table";
import { TabPanel, Tabs } from "../components/ui/tabs";
import { useResource } from "../hooks/useResource";
import { useCan } from "../lib/rbac";
import { alertTitle } from "../lib/alerts";
import { filterAlertHistory } from "../lib/alertHistory";
import { logQueryFor } from "../lib/ip";
import { channelBody, channelForm, type ChForm } from "../lib/alertChannels";
import { useI18n, type Key, type TFn } from "../i18n";
import { cn, fmtDateTime, relTime, toMs } from "../lib/utils";

const KINDS: { kind: AlertKind; label: string; icon: LucideIcon; color: string; hint: Key }[] = [
  { kind: "slack", label: "Slack", icon: Hash, color: "text-[#e01e5a]", hint: "hintSlack" },
  { kind: "mattermost", label: "Mattermost", icon: MessageSquare, color: "text-[#1e5ba3] dark:text-[#5b9bf0]", hint: "hintMattermost" },
  { kind: "discord", label: "Discord", icon: MessagesSquare, color: "text-[#5865f2]", hint: "hintDiscord" },
  { kind: "teams", label: "Microsoft Teams", icon: Users, color: "text-[#6264a7] dark:text-[#9ea0e0]", hint: "hintTeams" },
  { kind: "telegram", label: "Telegram", icon: Send, color: "text-[#229ed9]", hint: "hintTelegram" },
  { kind: "webhook", label: "Webhook", icon: Webhook, color: "text-fg-muted", hint: "hintWebhook" },
];
const kindMeta = (k: string) => KINDS.find((x) => x.kind === k) ?? KINDS[5];

const SEV: AlertSeverity[] = ["info", "warning", "critical"];
const sevTone: Record<string, Tone> = { info: "info", warning: "warn", critical: "danger" };
const sevKey: Record<AlertSeverity, Key> = { info: "sevInfo", warning: "sevWarning", critical: "sevCritical" };

const RULE_IDS = ["error_rate", "latency_p95", "traffic_spike", "rate_limited", "exploit", "security_events", "attack_source", "scan_suspect", "waitroom_queue", "redis_down", "redis_scripting", "cert_expiry", "acme_failed", "deploy_failed", "login_failed", "under_attack", "signin_failed", "signin_2fa", "log_dropped", "stream_bans_snapshot", "scenario_pressure"];
const THR_UNIT: Record<string, Key | ""> = {
  error_rate: "", latency_p95: "", traffic_spike: "unitTimes", rate_limited: "unitCount", exploit: "unitCount", waitroom_queue: "unitPeopleShort", cert_expiry: "unitDays", login_failed: "unitCount", signin_failed: "unitCount", log_dropped: "unitCount", scenario_pressure: "unitCount",
};
const THR_SUFFIX: Record<string, string> = { error_rate: "%", latency_p95: "ms" };
// rules whose counts the server keeps for one hour (per client IP, dropped access log records)
const HOUR_WINDOW_RULES = new Set(["attack_source", "scan_suspect", "log_dropped"]);

const ruleName = (t: TFn, id: string) => ((`rule_${id}`) in ruleKeys ? t(`rule_${id}` as Key) : id);
const ruleKeys: Record<string, true> = Object.fromEntries(RULE_IDS.map((r) => [`rule_${r}`, true]));

export default function Alerts() {
  const { t } = useI18n();
  const tabsId = useId();
  const [tab, setTab] = useState<"channels" | "rules" | "history">("channels");
  const [rulesDirty, setRulesDirty] = useState(false);
  const [pendingTab, setPendingTab] = useState<"channels" | "rules" | "history" | null>(null);
  const active = useResource<AlertActive[]>("/api/alerts/active", { poll: 10000 });
  const channels = useResource<AlertChannel[]>("/api/alerts/channels");

  if (channels.missing) {
    return (<><PageHeader title={t("navAlerts")} description={t("alertsDesc")} /><Card><ComingSoon icon={Bell} /></Card></>);
  }
  return (
    <>
      <PageHeader title={t("navAlerts")} description={t("alertsDesc")} />
      <ActiveStrip items={active.data} />
      <Tabs id={tabsId} label={t("alertViews")} className="mb-4" value={tab} onChange={(next) => {
        if (tab === "rules" && next !== "rules" && rulesDirty) setPendingTab(next);
        else setTab(next);
      }}
      tabs={[{ key: "channels", label: t("tabChannels") }, { key: "rules", label: t("tabRules") }, { key: "history", label: t("tabHistory") }]} />
      <TabPanel id={tabsId} tab={tab}>
        {tab === "channels" && <Channels res={channels} />}
        {tab === "rules" && <Rules onDirtyChange={setRulesDirty} />}
        {tab === "history" && <History />}
      </TabPanel>
      <ConfirmDialog open={!!pendingTab} onOpenChange={(o) => !o && setPendingTab(null)}
        title={t("discardTitle")} description={t("discardDesc")}
        confirmLabel={t("discardConfirm")} cancelLabel={t("keepEditing")}
        onConfirm={() => { if (pendingTab) { setRulesDirty(false); setTab(pendingTab); setPendingTab(null); } }} />
    </>
  );
}

const IP_RULES = new Set(["attack_source", "scan_suspect"]);
const HOST_RULES = new Set(["error_rate", "latency_p95", "rate_limited", "exploit"]);
const PAGE_FOR: Record<string, string> = { cert_expiry: "/certificates", acme_failed: "/certificates", waitroom_queue: "/waitrooms", deploy_failed: "/deployments", login_failed: "/audit" };

function ActiveStrip({ items }: { items: AlertActive[] | null }) {
  const { t, lang } = useI18n();
  const { can } = useCan();
  const ban = useSubmit();
  const [banning, setBanning] = useState<AlertActive | null>(null);
  if (!items?.length) return null;
  const banIP = (a: AlertActive) => ban.run(async () => {
    await api.post("/api/bans", { ip: a.key, duration_s: 86400, reason: a.title });
    toast.success(t("alBanned", { ip: a.key }));
  }, { deployed: false });
  return (
    <div className="mb-4 rounded-[3px] border border-danger/40 bg-danger/10 p-3.5">
      <div className="mb-2 flex items-center gap-2 text-sm font-semibold"><BellRing className="h-4 w-4 text-danger" aria-hidden />{t("activeNowN", { n: items.length })}</div>
      <ul className="space-y-2">
        {items.map((a) => (
          <li key={a.rule + a.key} className="rounded-lg border border-line bg-surface px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={sevTone[a.severity]} dot>{t(sevKey[a.severity])}</Badge>
              <span className="font-medium">{alertTitle(t, a)}</span>
              <time className="text-fg-subtle" dateTime={new Date(toMs(a.since)).toISOString()} title={fmtDateTime(toMs(a.since), lang)}>{t("since", { t: relTime(new Date(toMs(a.since)).toISOString(), lang) })}</time>
              <span className="ml-auto flex flex-wrap gap-1.5">
                {IP_RULES.has(a.rule) && <>
                  <Link to={`/traffic?tab=logs&range=1h&q=${encodeURIComponent(logQueryFor(a.key))}`} className={buttonClass("ghost", "sm")}><Search className="h-3.5 w-3.5" aria-hidden />{t("alViewLogs")}</Link>
                  {can && <Button size="sm" variant="danger" onClick={() => setBanning(a)}><Ban className="h-3.5 w-3.5" />{t("alBanIp")}</Button>}
                </>}
                {HOST_RULES.has(a.rule) && <Link to={`/traffic?host=${encodeURIComponent(a.key)}`} className={buttonClass("ghost", "sm")}><Activity className="h-3.5 w-3.5" aria-hidden />{t("alViewTraffic")}</Link>}
                {PAGE_FOR[a.rule] && <Link to={PAGE_FOR[a.rule]} className={buttonClass("ghost", "sm")}>{t("alOpen")}</Link>}
              </span>
            </div>
            {a.text && <p className="mt-1.5 text-fg-muted">{a.text}</p>}
          </li>
        ))}
      </ul>
      <ErrorBox error={ban.error} className="mt-2" />
      <ConfirmDialog open={!!banning} onOpenChange={(o) => !o && setBanning(null)} title={banning ? t("alBanConfirm", { ip: banning.key }) : ""}
        description={t("alBanConfirmDesc")} confirmLabel={t("alBanIp")} onConfirm={async () => { if (banning) await banIP(banning); }} />
    </div>
  );
}

/* ---------------------------------------------------------------- channels */

function Channels({ res }: { res: ReturnType<typeof useResource<AlertChannel[]>> }) {
  const { t } = useI18n();
  const hintToast = useHintToast();
  const toastError = useErrorToast();
  const { can } = useCan();
  const [editing, setEditing] = useState<{ id: number | null; form: ChForm } | null>(null);
  const dirty = useDirty(editing);
  const [created, setCreated] = useState<AlertChannel | null>(null);
  const [deleting, setDeleting] = useState<AlertChannel | null>(null);
  const { busy, error, setError, run } = useSubmit();
  const row = useSubmit();
  // channels whose test message is in flight: the server waits up to 10s for the reply
  const [testing, setTesting] = useState<ReadonlySet<number>>(() => new Set());

  const open = (c?: AlertChannel) => { setError(null); setEditing({ id: c?.id ?? null, form: channelForm(c) }); };
  const save = async () => {
    if (!editing) return;
    const r = await run(() => (editing.id ? api.put<{ channel: AlertChannel }>(`/api/alerts/channels/${editing.id}`, channelBody(editing.form, editing.id)) : api.post<{ channel: AlertChannel }>("/api/alerts/channels", channelBody(editing.form, null))), { deployed: false, success: undefined });
    if (r === undefined) return;
    res.reload(); setEditing(null);
    if (!editing.id) { setCreated(r.channel); return; }
    toast.success(t("savedOk"));
  };
  const test = async (c: AlertChannel) => {
    if (testing.has(c.id)) return;
    setTesting((s) => new Set(s).add(c.id));
    try {
      const r = await api.post<{ ok: boolean; status_code?: number; error?: string; hint?: string }>(`/api/alerts/channels/${c.id}/test`);
      if (r.ok) toast.success(`${t("testOk")} · ${c.name}`);
      else { const h = hintToast(r.hint); toast.error(`${t("testFail")}: ${r.error || r.status_code || ""}`, { description: h.hint || undefined, duration: h.duration, action: h.action }); }
    } catch (e) { toastError(e, { title: t("testFail") }); } finally { setTesting((s) => { const n = new Set(s); n.delete(c.id); return n; }); }
  };
  const toggle = async (c: AlertChannel, enabled: boolean) => {
    const r = await row.run(() => api.put(`/api/alerts/channels/${c.id}`, { name: c.name, kind: c.kind, enabled, min_severity: c.min_severity, events: c.events ?? [] }), { deployed: false });
    if (r !== undefined) res.reload();
  };
  const remove = async () => {
    if (!deleting) return;
    const r = await row.run(() => api.del(`/api/alerts/channels/${deleting.id}`), { deployed: false, success: t("channelDeletedToast") });
    if (r !== undefined) res.reload();
  };

  const f = editing?.form;
  const set = (p: Partial<ChForm>) => setEditing((e) => (e ? { ...e, form: { ...e.form, ...p } } : e));
  const meta = f ? kindMeta(f.kind) : KINDS[0];
  const isEdit = !!editing?.id;
  const secretPh = isEdit ? t("secretKeep") : undefined;

  return (
    <>
      <div className="mb-3 flex justify-end">{can && <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addChannel")}</Button>}</div>
      {res.loading ? <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-36 rounded-xl" />)}</div>
        : res.error && !res.data ? <ErrorBox error={res.error} />
          : !res.data?.length ? <Card><EmptyState icon={Bell} title={t("noChannels")} description={t("noChannelsDesc")} action={can ? <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addChannel")}</Button> : undefined} /></Card> : (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {res.data.map((c) => {
                const m = kindMeta(c.kind);
                return (
                  <Card key={c.id} className={cn("flex flex-col p-4 animate-rise", !c.enabled && "bg-surface-2")}>
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-3">
                        <span className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-line bg-surface-2"><m.icon className={cn("h-5 w-5", m.color)} aria-hidden /></span>
                        <div className="min-w-0"><div className="truncate text-sm font-semibold">{c.name}</div><div className="text-xs text-fg-subtle">{m.label}</div></div>
                      </div>
                      <RowMenu label={t("actionsFor", { name: c.name })} items={[
                        { label: t("edit"), icon: Pencil, onSelect: () => open(c) },
                        { label: t("testSend"), icon: FlaskConical, disabled: testing.has(c.id), onSelect: () => test(c) },
                        { label: t("delete"), icon: Trash2, danger: true, separatorBefore: true, onSelect: () => setDeleting(c) },
                      ]} />
                    </div>
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      <Badge tone={sevTone[c.min_severity]}>≥ {t(sevKey[c.min_severity])}</Badge>
                      <Badge>{c.events?.length ? t("nRules", { n: c.events.length }) : t("allRules")}</Badge>
                    </div>
                    {c.target_hint && <div className="mt-2 truncate font-mono text-xs text-fg-subtle" title={c.target_hint}>{c.target_hint}</div>}
                    <div className="mt-auto flex items-center justify-between pt-4">
                      <Switch checked={c.enabled} onCheckedChange={(v) => toggle(c, v)} label={`${c.name} ${t("enabled")}`} disabled={!can} />
                      {can && <Button size="sm" loading={testing.has(c.id)} onClick={() => test(c)}><FlaskConical className="h-3.5 w-3.5" />{t("testSend")}</Button>}
                    </div>
                  </Card>
                );
              })}
            </div>
          )}

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)} onSubmit={save} dirty={dirty} error={error} title={isEdit ? t("editChannel") : t("addChannel")} description={t("channelSheetDesc")}
        footer={<><SheetCancel /><Button type="submit" variant="primary" loading={busy}>{t("save")}</Button></>}>
        {f && (<>
          {error && <div className="px-6 pt-5"><ErrorBox error={error} /></div>}
          <FormSection title={t("chKindPick")}>
            <div role="radiogroup" aria-label={t("chKindPick")} className="grid grid-cols-2 gap-2 sm:grid-cols-3"
              onKeyDown={radioKeys(isEdit ? [f.kind] : KINDS.map((k) => k.kind), f.kind, (kind) => set({ kind })).onKeyDown}>
              {KINDS.map((k) => (
                <button key={k.kind} type="button" role="radio" aria-checked={f.kind === k.kind} disabled={isEdit && f.kind !== k.kind} tabIndex={f.kind === k.kind ? 0 : -1} onClick={() => set({ kind: k.kind })}
                  className={cn("flex flex-col items-center gap-1.5 rounded-xl border p-3 text-xs font-medium transition disabled:opacity-40",
                    f.kind === k.kind ? "border-brand bg-brand/5 ring-1 ring-brand/40" : "border-line hover:border-line-strong hover:bg-surface-2")}>
                  <k.icon className={cn("h-5 w-5", k.color)} aria-hidden />{k.label}
                </button>
              ))}
            </div>
            <p className="text-xs leading-5 text-fg-subtle">{t(meta.hint)}</p>
          </FormSection>
          <FormSection title={t("secBasic")}>
            <IdField label={t("name")} required error={fieldErr(error, "name")}>{(id) => <Input id={id} value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="ops-alerts" invalid={!!fieldErr(error, "name")} />}</IdField>
            {f.kind === "telegram" ? (<>
              <IdField label={t("fBotToken")} required={!isEdit} error={fieldErr(error, "bot_token")}>{(id) => <Input id={id} type="password" autoComplete="off" className="font-mono" value={f.bot_token} onChange={(e) => set({ bot_token: e.target.value })} placeholder={secretPh ?? "123456:ABC-DEF…"} />}</IdField>
              <IdField label={t("fChatId")} required={!isEdit} error={fieldErr(error, "chat_id")}>{(id) => <Input id={id} className="font-mono" value={f.chat_id} onChange={(e) => set({ chat_id: e.target.value })} placeholder={secretPh ?? "-1001234567890"} />}</IdField>
            </>) : (<>
              <IdField label={t("fUrl")} required={!isEdit} error={fieldErr(error, "url")}>{(id) => <Input id={id} type="password" autoComplete="off" className="font-mono" value={f.url} onChange={(e) => set({ url: e.target.value })} placeholder={secretPh ?? "https://…"} invalid={!!fieldErr(error, "url")} />}</IdField>
              {f.kind === "mattermost" && (<div className="grid gap-4 sm:grid-cols-2">
                <IdField label={t("fUsername")}>{(id) => <Input id={id} value={f.username} onChange={(e) => set({ username: e.target.value })} placeholder="Corvus" />}</IdField>
                <IdField label={t("fChannel")}>{(id) => <Input id={id} value={f.channel} onChange={(e) => set({ channel: e.target.value })} placeholder="town-square" />}</IdField>
              </div>)}
              {f.kind === "webhook" && <IdField label={t("fSecret")} error={fieldErr(error, "secret")}>{(id) => <Input id={id} type="password" autoComplete="off" className="font-mono" value={f.clear_secret ? "" : f.secret} disabled={f.clear_secret} onChange={(e) => set({ secret: e.target.value })} placeholder={isEdit && f.has_secret ? secretPh : undefined} />}</IdField>}
              {f.kind === "webhook" && isEdit && f.has_secret && <SwitchRow label={t("clearSecret")} checked={f.clear_secret} onChange={(v) => set({ clear_secret: v, secret: "" })} />}
            </>)}
            <SwitchRow label={t("enabled")} checked={f.enabled} onChange={(v) => set({ enabled: v })} />
          </FormSection>
          <FormSection title={t("minSeverity")}>
            <Segmented label={t("minSeverity")} value={f.min_severity} onChange={(v) => set({ min_severity: v })} options={SEV.map((s) => ({ value: s, label: t(sevKey[s]) }))} />
          </FormSection>
          <FormSection title={t("chEvents")} description={t("chEventsDesc")}>
            <div className="grid gap-1 sm:grid-cols-2">
              {RULE_IDS.map((r) => (
                <label key={r} className="flex cursor-pointer items-center gap-2 rounded-lg px-2 py-1.5 text-sm hover:bg-surface-2">
                  <input type="checkbox" className="h-4 w-4 accent-[rgb(var(--brand-solid))]" checked={f.events.includes(r)}
                    onChange={(e) => set({ events: e.target.checked ? [...f.events, r] : f.events.filter((x) => x !== r) })} />{ruleName(t, r)}
                </label>
              ))}
            </div>
          </FormSection>
        </>)}
      </Sheet>

      <ConfirmDialog open={!!created} danger={false} onOpenChange={(o) => !o && setCreated(null)} title={t("chCreated")} description={t("chCreatedTest")} confirmLabel={t("testSend")}
        onConfirm={async () => { if (created) await test(created); }} />
      <ConfirmDialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)} title={t("deleteChannelTitle")} description={t("confirmDelete")} confirmLabel={t("delete")} onConfirm={remove}>
        {deleting && <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm font-medium">{deleting.name}</div>}
      </ConfirmDialog>
    </>
  );
}

/* ------------------------------------------------------------------- rules */

function Rules({ onDirtyChange }: { onDirtyChange: (dirty: boolean) => void }) {
  const { t } = useI18n();
  const { can } = useCan();
  const res = useResource<{ settings: AlertSettings; rules: AlertRuleInfo[] }>("/api/alerts/rules");
  const [s, setS] = useState<AlertSettings | null>(null);
  const { busy, error, run } = useSubmit();
  useEffect(() => { if (res.data) setS(structuredClone(res.data.settings)); }, [res.data]);
  const dirty = !!s && !!res.data && JSON.stringify(s) !== JSON.stringify(res.data.settings);
  useEffect(() => { onDirtyChange(dirty); }, [dirty, onDirtyChange]);
  useEffect(() => () => onDirtyChange(false), [onDirtyChange]);

  if (res.loading) return <Skeleton className="h-72 rounded-xl" />;
  if (res.missing) return <Card><ComingSoon icon={Bell} /></Card>;
  if (res.error && !res.data) return <ErrorBox error={res.error} />;
  if (!s || !res.data) return <Callout tone="warn">{t("rulesUnavailable")}</Callout>;

  const setRule = (id: string, p: Partial<AlertRuleCfg>) => setS({ ...s, rules: { ...s.rules, [id]: { ...(s.rules[id] ?? res.data!.rules.find((r) => r.id === id)!.default), ...p } } });
  const save = async () => {
    const r = await run(() => api.put("/api/alerts/rules", s), { deployed: false, success: t("rulesSaved") });
    if (r !== undefined) res.reload();
  };
  const infos = res.data.rules;

  return (
    <fieldset disabled={!can} className="min-w-0 space-y-5">
      <ErrorBox error={error} />
      {/* the API reports rule settings errors under the field "settings" */}
      {fieldErr(error, "settings") && <p role="alert" className="text-sm text-danger">{fieldErr(error, "settings")}</p>}
      <Card>
        <CardHeader icon={Bell} title={t("globalSettings")} />
        <div className="grid gap-5 px-4 pb-4 pt-1 md:grid-cols-2">
          <IdField label={t("cooldown")} hint={t("cooldownHint")} error={fieldErr(error, "cooldown_s")}>
            {(id) => <NumberInput id={id} min={1} value={Math.round(s.cooldown_s / 60)} onChange={(v) => setS({ ...s, cooldown_s: v * 60 })} suffix={t("unitMin")} />}
          </IdField>
          <Field label={t("alertLang")}>
            <Segmented label={t("alertLang")} value={s.language} onChange={(v) => setS({ ...s, language: v })} options={[{ value: "ko", label: "한국어" }, { value: "en", label: "English" }]} />
          </Field>
          <IdField label={t("publicUrl")} hint={t("publicUrlHint")} error={fieldErr(error, "public_url")}>
            {(id) => <Input id={id} className="font-mono" value={s.public_url} onChange={(e) => setS({ ...s, public_url: e.target.value })} placeholder="https://corvus.example.com:9443" />}
          </IdField>
          <div className="self-end"><SwitchRow label={t("sendResolved")} description={t("sendResolvedDesc")} checked={s.send_resolved} onChange={(v) => setS({ ...s, send_resolved: v })} /></div>
        </div>
      </Card>

      <Card>
        <ul className="divide-y divide-line">
          {infos.map((info) => {
            const cfg = s.rules[info.id] ?? info.default;
            const known = ruleKeys[`rule_${info.id}`];
            const has = (p: string) => info.params?.includes(p);
            const unitKey = THR_UNIT[info.id];
            const name = ruleName(t, info.id);
            const fieldName = (label: string) => `${name}, ${label}`;
            const thresholdLabel = known && unitKey !== undefined ? t(`thrl_${info.id}` as Key) : t("threshold");
            const minRequestsLabel = info.id === "traffic_spike" ? t("minRps") : t("minRequests");
            return (
              <li key={info.id} className="grid gap-4 px-4 py-4 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-center">
                <div className="flex min-w-0 items-start gap-3">
                  <div className="pt-0.5"><Switch checked={cfg.enabled} onCheckedChange={(v) => setRule(info.id, { enabled: v })} label={name} disabled={!can} /></div>
                  <div className="min-w-0">
                    <div className="text-sm font-semibold">{name}</div>
                    <p className="mt-0.5 text-xs text-fg-subtle">{known ? t(`ruled_${info.id}` as Key) : ""}</p>
                  </div>
                </div>
                <div className={cn("flex flex-wrap items-end gap-3", !cfg.enabled && "opacity-50")}>
                  {has("threshold") && (
                    <label className="w-36 text-xs text-fg-subtle">{thresholdLabel}
                      <NumberInput min={0} step={info.id === "traffic_spike" ? 0.5 : 1} value={cfg.threshold ?? 0} onChange={(v) => setRule(info.id, { threshold: v })}
                        suffix={THR_SUFFIX[info.id] ?? (unitKey ? t(unitKey) : info.unit)} aria-label={fieldName(thresholdLabel)} />
                    </label>
                  )}
                  {has("window_s") && (
                    <label className="w-28 text-xs text-fg-subtle">{t("windowMin")}
                      <NumberInput min={1} max={HOUR_WINDOW_RULES.has(info.id) ? 60 : 1440} value={Math.round((cfg.window_s ?? 60) / 60)} onChange={(v) => setRule(info.id, { window_s: v * 60 })} aria-label={fieldName(t("windowMin"))} suffix={t("unitMin")} />
                    </label>
                  )}
                  {has("min_requests") && (
                    <label className="w-32 text-xs text-fg-subtle">{minRequestsLabel}
                      <NumberInput min={0} value={cfg.min_requests ?? 0} onChange={(v) => setRule(info.id, { min_requests: v })} aria-label={fieldName(minRequestsLabel)} suffix={info.id === "traffic_spike" ? "rps" : t("unitCount")} />
                    </label>
                  )}
                  <label className="w-28 text-xs text-fg-subtle">{t("severity")}
                    <Select value={cfg.severity} onChange={(e) => setRule(info.id, { severity: e.target.value as AlertSeverity })} aria-label={fieldName(t("severity"))}>
                      {SEV.map((x) => <option key={x} value={x}>{t(sevKey[x])}</option>)}
                    </Select>
                  </label>
                </div>
              </li>
            );
          })}
        </ul>
      </Card>
      {can && <div className="sticky bottom-0 -mx-4 flex justify-end border-t border-line bg-surface px-4 py-3 sm:-mx-6 sm:px-6 lg:-mx-8 lg:px-8">
        <Button variant="primary" loading={busy} disabled={!dirty} onClick={save}><Save className="h-4 w-4" />{t("rulesSave")}</Button>
      </div>}
    </fieldset>
  );
}

/* ----------------------------------------------------------------- history */

function History() {
  const { t, lang } = useI18n();
  const res = useResource<AlertHistoryItem[]>("/api/alerts/history?limit=200", { poll: 15000 });
  const [open, setOpen] = useState<number | null>(null);
  const [q, setQ] = useState("");
  const items = useMemo(() => res.data ?? [], [res.data]);
  const filtered = useMemo(() => filterAlertHistory(items, q, (rule) => ruleName(t, rule)), [items, q, t]);
  const stTone: Record<string, Tone> = { firing: "danger", resolved: "ok", test: "neutral" };
  const stKey: Record<string, Key> = { firing: "stFiring", resolved: "stResolved", test: "stTest" };

  return (
    <Card>
      {res.loading ? <TableSkeleton cols={5} rows={6} /> : res.missing ? <ComingSoon icon={Bell} /> : res.error && !res.data ? <div className="p-4"><ErrorBox error={res.error} /></div> : !items.length ? (
        <EmptyState icon={Bell} title={t("noHistory")} description={t("noHistoryDesc")} />
      ) : (
        <>
          <Toolbar>
            <SearchInput className="w-full sm:w-64" value={q} onChange={setQ} placeholder={t("historySearch")} />
            <span className="ml-auto text-xs text-fg-subtle num">{t("nItems", { n: filtered.length })}</span>
          </Toolbar>
          {!filtered.length ? <EmptyState icon={Bell} title={t("noResults")} description={t("noResultsDesc")} /> : (
            <Table>
              <THead><tr><Th>{t("when")}</Th><Th>{t("status")}</Th><Th>{t("severity")}</Th><Th>{t("action")}</Th><Th className="hidden md:table-cell">{t("delivery")}</Th><Th className="w-10"><span className="sr-only">{t("details")}</span></Th></tr></THead>
              <tbody>
                {filtered.map((h) => {
                  const isOpen = open === h.id;
                  return (
                    <Fragment key={h.id}>
                      <Tr {...clickableRow(() => setOpen(isOpen ? null : h.id))}>
                        <Td className="whitespace-nowrap"><div className="text-sm">{relTime(new Date(toMs(h.ts)).toISOString(), lang)}</div><div className="num text-xs text-fg-subtle">{fmtDateTime(toMs(h.ts), lang)}</div></Td>
                        <Td><Badge tone={stTone[h.status] ?? "neutral"} dot>{t(stKey[h.status] ?? "stTest")}</Badge></Td>
                        <Td><Badge tone={sevTone[h.severity] ?? "neutral"}>{t(sevKey[h.severity] ?? "sevInfo")}</Badge></Td>
                        <Td className="max-w-[24rem]"><div className="truncate text-sm font-medium">{h.title}</div><div className="text-xs text-fg-subtle">{ruleName(t, h.rule)}</div></Td>
                        <Td className="hidden md:table-cell">
                          <div className="flex flex-wrap gap-1.5">
                            {h.results?.length ? h.results.map((r) => (
                              <Tip key={r.channel_id} label={r.ok ? r.channel : `${r.channel}: ${r.error ?? ""}`}>
                                <span tabIndex={0} className={tipTrigger}><Badge tone={r.ok ? "ok" : "danger"} icon={r.ok ? Check : X}>{r.channel}</Badge></span>
                              </Tip>
                            )) : <span className="text-xs text-fg-subtle">{t("noDelivery")}</span>}
                          </div>
                        </Td>
                        <Td><RowButton expanded={isOpen} onClick={() => setOpen(isOpen ? null : h.id)} className="grid h-6 w-6 place-items-center text-fg-subtle hover:bg-surface-3"><ChevronDown className={cn("h-4 w-4 transition", isOpen && "rotate-180")} aria-hidden /><span className="sr-only">{t("details")}: {h.title}</span></RowButton></Td>
                      </Tr>
                      {isOpen && (
                        <tr className="border-b border-line bg-surface-2/40"><td colSpan={6} className="px-4 py-3">
                          <pre className="whitespace-pre-wrap break-words font-sans text-sm text-fg-muted">{h.message}</pre>
                          {h.results?.some((r) => !r.ok) && (
                            <ul className="mt-2 space-y-1 text-xs text-danger"><AlertTriangle className="mr-1 inline h-3 w-3" />{h.results.filter((r) => !r.ok).map((r) => <li key={r.channel_id} className="ml-4 list-disc">{r.channel}: {r.error}<ErrorHint code={r.hint} className="mt-0.5" /></li>)}</ul>
                          )}
                        </td></tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </Table>
          )}
        </>
      )}
    </Card>
  );
}
