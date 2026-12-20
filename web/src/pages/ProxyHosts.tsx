import { useMemo, useRef, useState } from "react";
import { AlertTriangle, ArrowRight, Copy, FileText, Globe, Lock, Pencil, Plus, ShieldAlert, ShieldCheck, Trash2, Users, Zap, Gauge, Server, KeyRound, ExternalLink, UserPlus, X, Siren, ShieldOff, LogIn } from "lucide-react";
import { toast } from "sonner";
import { Link } from "react-router-dom";
import { api, type ProxyTarget, type AccessList, type ClientIPMode, type HostLogin, type ProxyHost, type SigninGroup, type StaticPage, type RateLimit, type SecurityHeaders, type BotsStatus, type UnderAttackStatus, type UpstreamError, type Waitroom, type NetworkSettings } from "../api";
import { ConnCheck, UpstreamBadge, UpstreamCallout } from "../components/ConnCheck";
import { BackendTlsFields, defaultBackendTls, legacyBackendTls } from "../components/BackendTlsFields";
import { FakeBotsFields, UnderAttackFields } from "../components/UnderAttackFields";
import { ExploitExemptFields } from "../components/ExploitExemptFields";
import { LocationsBadge, LocationsFields } from "../components/LocationsFields";
import { RateLimitPathsFields } from "../components/RateLimitPathsFields";
import { rateLabel } from "../lib/rateLimitSort";
import { StaticPageFields, blankPage, hostSearchText, pageLabel, pageOf } from "../components/StaticPageFields";
import { NoteLine, NotesSection } from "../components/NotesField";
import { MoreDomains, SortTh, SslBadge, useCertificates, useHostList } from "../components/hosts";
import { Pagination } from "../components/Pagination";
import { ErrorBox, PageHeader, RefreshError, Toolbar, useSubmit } from "../components/common";
import { Button, IconButton } from "../components/ui/button";
import { Badge, Callout, Card, EmptyState, Mono, TableSkeleton } from "../components/ui/display";
import { Field, FormSection, IdField, Input, NumberInput, Segmented, Select, SearchInput, Switch, SwitchRow, TagInput, Textarea, fieldErr } from "../components/ui/form";
import { ConfirmDialog, RowMenu, Sheet, SheetCancel, Tip, tipTrigger, useDirty } from "../components/ui/overlay";
import { MultiPicker } from "../components/ui/picker";
import { servesConsole } from "../locales/consolehost.i18n";
import { Table, THead, Td, Th, Tr } from "../components/ui/table";
import { useResource } from "../hooks/useResource";
import { useCan } from "../lib/rbac";
import { uaConfig, UA_DEFAULTS } from "../lib/underAttack";
import { fakeBotsOf } from "../lib/bots";
import { http3Notice } from "../lib/http3";
import { useI18n } from "../i18n";
import { useDnsProviders } from "../hooks/useDnsProviders";
import { DnsFields, dnsRequest, newDnsChoice, type DnsChoice, type DnsRequest } from "../components/DnsFields";
import { useApp } from "../lib/app";
import { cn, copyText, fmtDateTime, relTime } from "../lib/utils";

interface AuthUser { username: string; password: string; existing?: boolean }
interface BasicAuthForm { enabled: boolean; users: AuthUser[] }
const authFrom = (h?: ProxyHost): BasicAuthForm => {
  const users = (h?.basic_auth_users ?? []).map((u) => ({ username: u, password: "", existing: true }));
  return { enabled: users.length > 0, users };
};

interface CertReq { email: string; dns: boolean; dnsc: DnsChoice; staging: boolean; agree: boolean }

/** What visitors must do before the site opens: nothing, Basic auth, or the login page (#294). */
type Gate = "none" | "basic" | "page";
const blankLogin: HostLogin = { enabled: false, mode: "pin", group_ids: [], session_hours: 168, exclude_paths: [], pass_user: false, pin: "" };
const loginOf = (l?: HostLogin): HostLogin => ({
  ...blankLogin, ...l, mode: l?.mode || "pin", group_ids: l?.group_ids ?? [], exclude_paths: l?.exclude_paths ?? [], session_hours: l?.session_hours || 168, pin: "",
});
/** Session length choices (hours); a value set through the API is shown as well. */
const SESSION_HOURS = [[1, "hlHours1"], [8, "hlHours8"], [24, "hlDays1"], [168, "hlDays7"], [720, "hlDays30"]] as const;

type Form = Omit<ProxyHost, "id" | "created_at" | "updated_at">;

const blank: Form = {
  domains: [], forward_scheme: "http", forward_host: "", forward_port: 80, websocket: true, certificate_id: null,
  ssl_forced: false, http2: true, http3: false, waitroom_id: null, waitroom_path: "/", advanced_config: "", enabled: true,
  client_ip: "direct", rate_limit_id: null, rate_limit_paths: [], access_list_id: null, block_exploits: true,
  body_inspection: "log", body_max_kb: 1024, security_headers: "off",
  // a new host refuses bodies above the inspection limit in block mode (hosts from before
  // the setting let them pass, which the API reports)
  body_oversize: "block", body_oversize_pass: [], exploit_exempt: [],
  max_upload_mb: null, upstream_timeout_s: null, gzip: true, notes: "",
  under_attack: "off", under_attack_config: { ...UA_DEFAULTS }, fake_bots: "off", locations: [], extra_targets: [],
  content: "forward", page: { ...blankPage }, login: { ...blankLogin }, backend_tls: { ...defaultBackendTls },
};

/** Backends per host, including the forward host (validate.MaxTargets). */
const MAX_TARGETS = 32;

function toForm(h: ProxyHost): Form {
  const { id: _i, created_at: _c, updated_at: _u, ...rest } = h;
  return { ...blank, ...rest, under_attack: rest.under_attack ?? "off", under_attack_config: uaConfig(rest.under_attack_config), fake_bots: fakeBotsOf(rest.fake_bots), locations: rest.locations ?? [], rate_limit_paths: rest.rate_limit_paths ?? [], extra_targets: rest.extra_targets ?? [],
    content: rest.content ?? "forward", page: pageOf(rest.page), login: loginOf(rest.login), backend_tls: { ...legacyBackendTls, ...rest.backend_tls },
    // a page host without a forward target: the form starts with the defaults for switching
    ...(rest.content === "page" && !rest.forward_host ? { forward_port: 80, forward_scheme: "http" } : {}) };
}

export default function ProxyHosts() {
  const { t, lang } = useI18n();
  const { can, isAdmin } = useCan();
  const hosts = useResource<ProxyHost[]>("/api/proxy-hosts", { poll: 15000 });
  const { certs, byId: certById } = useCertificates();
  const providers = useDnsProviders();
  const { user } = useApp();
  const rooms = useResource<Waitroom[]>("/api/waitrooms");
  const limits = useResource<RateLimit[]>("/api/rate-limits");
  const lists = useResource<AccessList[]>("/api/access-lists");
  const ua = useResource<UnderAttackStatus[]>("/api/under-attack", { poll: 10000 });
  const botsSt = useResource<BotsStatus>("/api/bots");
  const uaById = useMemo(() => new Map((ua.data ?? []).map((s) => [s.host_id, s])), [ua.data]);
  const uaOf = (id: number | null | undefined) => (id == null ? undefined : uaById.get(id));
  // latest upstream failure per host (gateway log, last 15 minutes)
  const upErrs = useResource<UpstreamError[]>("/api/upstream-errors", { poll: 15000 });
  const upErrById = useMemo(() => new Map((upErrs.data ?? []).map((e) => [e.host_id, e])), [upErrs.data]);

  const [q, setQ] = useState("");
  // htmlMissing: the host's custom page HTML could not be loaded; it is left out on save (kept as stored)
  // hadLogin: the host has stored login settings (sent on save even when off, so turning it off sticks)
  // pinOpen: the PIN field is shown although a PIN is set (to change it)
  const [editing, setEditing] = useState<{ id: number | null; form: Form; req: CertReq | null; auth: BasicAuthForm; htmlMissing?: boolean; hadLogin?: boolean; pinOpen?: boolean } | null>(null);
  const dirty = useDirty(editing);
  // the gateway's HTTP/3 switch (CORVUS_HTTP3), to explain a host switch that has no effect
  const net = useResource<NetworkSettings>(editing ? "/api/settings/network" : null);
  const [deleting, setDeleting] = useState<ProxyHost | null>(null);
  const { busy, error, setError, run } = useSubmit();
  const rowAction = useSubmit({ toastAll: true });

  const roomById = useMemo(() => new Map((rooms.data ?? []).map((r) => [r.id, r])), [rooms.data]);
  const limitById = useMemo(() => new Map((limits.data ?? []).map((r) => [r.id, r])), [limits.data]);
  const certName = (id: number | null) => (id == null ? undefined : certById.get(id)?.name);

  // Fields introduced after the base API are hidden when the backend does not return them.
  const sample = hosts.data?.[0];
  const has = (k: string) => !sample || k in sample;
  const showClientIp = has("client_ip");
  const showExploits = has("block_exploits");
  const showBody = has("body_inspection");
  const showOversize = has("body_oversize");
  const showExempt = has("exploit_exempt");
  const showHeaders = has("security_headers");
  const showUA = has("under_attack");
  const showFakeBots = has("fake_bots");
  const showLocations = has("locations");
  const showPool = has("extra_targets");
  const showContent = has("content");
  const showTuning = has("gzip");
  const showHttp3 = has("http3");
  const showLimits = !limits.missing && has("rate_limit_id");
  const showLimitPaths = showLimits && has("rate_limit_paths");
  const showLists = !lists.missing && has("access_list_id");
  const showLogin = has("login");
  const signinGroups = useResource<SigninGroup[]>(showLogin ? "/api/signin-groups" : null);

  const list = useHostList(hosts.data, q, (h) => hostSearchText(h, t));

  const openSeq = useRef(0);
  const open = async (h?: ProxyHost) => {
    const seq = ++openSeq.current;
    setError(null);
    if (showLogin) signinGroups.reload();
    let htmlMissing = false;
    // The list leaves custom page HTML out (html_bytes only): load the host before the form opens.
    if (h && (h.page?.html_bytes ?? 0) > 0 && !h.page?.html) {
      try { h = await api.get<ProxyHost>(`/api/proxy-hosts/${h.id}`); } catch { htmlMissing = true; toast.error(t("spHtmlNotLoaded")); }
      // another host (or "add") was opened while this one was loading: leave that form alone
      if (seq !== openSeq.current) return;
    }
    setEditing({ id: h?.id ?? null, form: h ? toForm(h) : { ...blank }, req: null, auth: authFrom(h), htmlMissing, hadLogin: !!(h?.login?.enabled || h?.login?.mode) });
  };
  const newReq = (): CertReq => ({ email: user.email, dns: false, dnsc: newDnsChoice(providers[0]), staging: false, agree: false });

  const save = async () => {
    if (!editing) return;
    const { id, form, req, auth } = editing;
    const body: Partial<Omit<Form, "page">> & {
      page?: Partial<StaticPage>;
      basic_auth?: { enabled: boolean; users: { username: string; password: string }[] };
      certificate_request?: { email: string; dns_challenge: boolean; staging: boolean } & Partial<DnsRequest>;
    } = { ...form };
    delete body.basic_auth_users;
    delete body.access_list_id;
    body.basic_auth = { enabled: auth.enabled, users: auth.enabled ? auth.users.map(({ username, password }) => ({ username: username.trim(), password })) : [] };
    if (req) {
      const dns = wildcard || req.dns;
      body.certificate_id = null;
      body.certificate_request = { email: req.email, dns_challenge: dns, staging: req.staging, ...(dns ? dnsRequest(req.dnsc) : {}) };
    }
    if (!showClientIp) { delete body.client_ip; }
    if (!showExploits) { delete body.block_exploits; }
    if (!showBody) { delete body.body_inspection; delete body.body_max_kb; }
    if (!showOversize) { delete body.body_oversize; delete body.body_oversize_pass; }
    if (!showExempt) { delete body.exploit_exempt; }
    if (!showHeaders) { delete body.security_headers; }
    if (!showTuning) { delete body.max_upload_mb; delete body.upstream_timeout_s; delete body.gzip; }
    if (!showUA) { delete body.under_attack; delete body.under_attack_config; }
    if (!showFakeBots) { delete body.fake_bots; }
    if (!showHttp3) { delete body.http3; }
    if (!showLocations) { delete body.locations; }
    if (!showPool) { delete body.extra_targets; }
    // page: sent in page mode only (omitted = unchanged, so switching back keeps it)
    if (!showContent) { delete body.content; delete body.page; } else if (form.content !== "page") { delete body.page; }
    else if (form.page) {
      // html_bytes is read-only; html omitted = the stored page is kept (not loaded, or unchanged)
      const { html_bytes: _b, ...page } = form.page;
      body.page = editing.htmlMissing && !page.html ? { ...page, html: undefined } : page;
    }
    if (!showLimits) { delete body.rate_limit_id; }
    if (!showLimitPaths) { delete body.rate_limit_paths; }
    if (!showLists) { delete body.basic_auth; }
    // login: pin is write-only ("" keeps the stored one), pin_set is read-only
    const hl = form.login;
    if (!showLogin || !hl || (!hl.enabled && !editing.hadLogin)) delete body.login;
    else body.login = { enabled: hl.enabled, mode: hl.mode, group_ids: hl.group_ids, session_hours: hl.session_hours, exclude_paths: hl.exclude_paths,
      pass_user: hl.mode === "users" && hl.pass_user, ...(hl.mode === "pin" && hl.pin ? { pin: hl.pin } : {}) };
    const r = await run(() => (id ? api.put(`/api/proxy-hosts/${id}`, body) : api.post("/api/proxy-hosts", body)), { success: req ? undefined : t("savedDeployed") });
    if (r !== undefined) { if (req) toast.success(t("savedIssuing")); setEditing(null); certs.reload(); hosts.reload(); window.dispatchEvent(new Event("corvus:refresh")); }
  };

  const [disabling, setDisabling] = useState<ProxyHost | null>(null);
  const toggle = async (h: ProxyHost, enabled: boolean) => {
    if (!enabled && servesConsole(h.domains) && disabling?.id !== h.id) { setDisabling(h); return; }
    const r = await rowAction.run(() => api.patch(`/api/proxy-hosts/${h.id}`, { enabled }), { success: enabled ? t("hostEnabled") : t("hostDisabled") });
    if (r !== undefined) { hosts.reload(); window.dispatchEvent(new Event("corvus:refresh")); }
  };

  const deactivate = async (id: number) => {
    const r = await rowAction.run(() => api.post(`/api/proxy-hosts/${id}/under-attack/deactivate`), { success: t("uaDeactivated") });
    if (r !== undefined) { ua.reload(); window.dispatchEvent(new Event("corvus:refresh")); }
  };

  const remove = async () => {
    if (!deleting) return;
    const r = await rowAction.run(() => api.del(`/api/proxy-hosts/${deleting.id}`), { success: t("deletedDeployed") });
    if (r !== undefined) { hosts.reload(); window.dispatchEvent(new Event("corvus:refresh")); }
  };

  const f = editing?.form;
  const editingConsole = !!editing?.id && servesConsole((hosts.data ?? []).find((x) => x.id === editing.id)?.domains ?? []);
  const set = (patch: Partial<Form>) => setEditing((e) => (e ? { ...e, form: { ...e.form, ...patch } } : e));
  const req = editing?.req ?? null;
  const setReq = (patch: Partial<CertReq>) => setEditing((e) => (e && e.req ? { ...e, req: { ...e.req, ...patch } } : e));
  const wildcard = !!f?.domains.some((d) => d.startsWith("*."));
  const useDns = wildcard || !!req?.dns;
  const hasCert = !!f?.certificate_id || !!req;
  const noDomain = f && f.domains.length === 0;
  const login = f?.login;
  const setLogin = (l: HostLogin) => set({ login: l });
  const gate: Gate = editing?.auth.enabled ? "basic" : login?.enabled ? "page" : "none";
  // Basic auth and the login page exclude each other (the API refuses both at once)
  const setGate = (g: Gate) => setEditing((e) => e && {
    ...e,
    auth: { enabled: g === "basic", users: g === "basic" && !e.auth.users.length ? [{ username: "", password: "" }] : e.auth.users },
    form: { ...e.form, login: { ...(e.form.login ?? blankLogin), enabled: g === "page" } },
  });

  return (
    <>
      <PageHeader title={t("navHosts")} description={t("hostsDesc")} actions={can && <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addHost")}</Button>} />
      <Card>
        <Toolbar>
          <SearchInput className="w-full sm:w-72" value={q} onChange={setQ} placeholder={t("searchHosts")} />
          <span className="ml-auto text-xs text-fg-subtle num">{t("nItems", { n: list.rows.length })}</span>
        </Toolbar>
        <RefreshError res={hosts} className="m-3" />
        {hosts.loading ? <TableSkeleton cols={5} /> : hosts.error && !hosts.data ? <div className="p-4"><ErrorBox error={hosts.error} /></div> :
          !hosts.data?.length ? (
            <EmptyState icon={Globe} title={t("noHosts")} description={t("noHostsDesc")} action={can ? <Button variant="primary" onClick={() => open()}><Plus className="h-4 w-4" />{t("addHost")}</Button> : undefined} />
          ) : !list.rows.length ? (
            <EmptyState icon={Globe} title={t("noResults")} description={t("noResultsDesc")} />
          ) : (
            <Table>
              <THead><tr>
                <SortTh label={t("domains")} k="domain" sort={list.sort} onSort={list.toggle} /><Th className="hidden md:table-cell">{t("forwardTo")}</Th><Th className="hidden sm:table-cell">{t("sslCol")}</Th><Th className="hidden lg:table-cell">{t("protection")}</Th>
                <SortTh label={t("lastUpdated")} k="updated" sort={list.sort} onSort={list.toggle} className="hidden xl:table-cell" />
                <Th>{t("status")}</Th><Th className="w-12"><span className="sr-only">{t("actions")}</span></Th>
              </tr></THead>
              <tbody>
                {list.shown.map((h) => {
                  const certLabel = certName(h.certificate_id);
                  const uaSt = uaOf(h.id);
                  return (
                    <Tr key={h.id}>
                      <Td>
                        <div className="flex items-center gap-2">
                          <a href={`${h.certificate_id ? "https" : "http"}://${h.domains[0]?.replace(/^\*\./, "")}`} target="_blank" rel="noreferrer noopener" className="group inline-flex items-center gap-1.5 font-medium text-fg hover:text-brand">
                            {h.domains[0]}<ExternalLink className="h-3 w-3 opacity-0 transition group-hover:opacity-70" aria-hidden />
                          </a>
                          <MoreDomains domains={h.domains} />
                          {uaSt?.active && <Tip label={uaSt.reason || t("uaOn")}><span tabIndex={0} className={tipTrigger}><Badge tone="danger" icon={Siren}>{t("uaBadge")}</Badge></span></Tip>}
                          {upErrById.has(h.id) && <UpstreamBadge err={upErrById.get(h.id)!} />}
                          {servesConsole(h.domains) && <Tip label={t("consoleHostTitle")}><span tabIndex={0} className={tipTrigger}><Badge tone="info">{t("consoleHostBadge")}</Badge></span></Tip>}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-xs text-fg-subtle">
                          {certLabel ? <span className="inline-flex items-center gap-1"><Lock className="h-3 w-3 text-ok" aria-hidden />{certLabel}</span> : <span>{t("noTls")}</span>}
                          <span className="hidden sm:inline xl:hidden">· {relTime(h.updated_at, lang)}</span>
                        </div>
                        <NoteLine notes={h.notes} />
                      </Td>
                      <Td className="hidden md:table-cell">
                        {h.content === "page" ? (
                          <span className="inline-flex items-center gap-1.5 text-sm text-fg-muted"><FileText className="h-3 w-3 text-fg-subtle" aria-hidden />{t("spListPage", { name: pageLabel(t, h.page) })}</span>
                        ) : (
                          <Mono className="inline-flex items-center gap-1.5 text-fg-muted"><ArrowRight className="h-3 w-3 text-fg-subtle" aria-hidden />{h.forward_scheme}://{h.forward_host}:{h.forward_port}</Mono>
                        )}
                        {h.content !== "page" && (h.extra_targets?.length ?? 0) > 0 && (
                          <Tip label={<span className="block font-mono">{[{ forward_host: h.forward_host, forward_port: h.forward_port }, ...h.extra_targets!].map((x) => <span key={`${x.forward_host}:${x.forward_port}`} className="block">{x.forward_host}:{x.forward_port}</span>)}</span>}>
                            <span tabIndex={0} className={cn(tipTrigger, "ml-1.5 align-middle")}><Badge tone="info" icon={Server}>{t("poolCount", { n: h.extra_targets!.length + 1 })}</Badge></span>
                          </Tip>
                        )}
                        <LocationsBadge locations={h.locations} />
                      </Td>
                      <Td className="hidden sm:table-cell"><SslBadge cert={h.certificate_id == null ? undefined : certById.get(h.certificate_id)} /></Td>
                      <Td className="hidden lg:table-cell">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {h.ssl_forced && <Badge tone="ok" icon={Lock}>HTTPS</Badge>}
                          {h.websocket && <Badge icon={Zap}>WS</Badge>}
                          {h.waitroom_id != null && <Badge tone="brand" icon={Users}>{roomById.get(h.waitroom_id)?.name ?? t("navRooms")}</Badge>}
                          {h.rate_limit_id != null && <Badge tone="info" icon={Gauge}>{limitById.get(h.rate_limit_id)?.name ?? t("rateLimitShort")}</Badge>}
                          {(h.basic_auth_users?.length ?? 0) > 0 && <Badge tone="info" icon={KeyRound}>{t("basicAuthBadge")}</Badge>}
                          {h.login?.enabled && <Badge tone="info" icon={LogIn}>{h.login.mode === "users" ? t("hlBadgeUsers") : t("hlBadgePin")}</Badge>}
                          {h.block_exploits && <Badge tone="warn" icon={ShieldAlert}>{t("exploitShort")}</Badge>}
                          {h.under_attack === "auto" && !uaSt?.active && <Badge icon={Siren}>{t("uaAutoArmed")}</Badge>}
                          {h.security_headers && h.security_headers !== "off" && <Badge tone="ok" icon={ShieldCheck}>{t("headersShort")} · {h.security_headers === "strict" ? t("shStrict") : t("shBasic")}</Badge>}
                          {h.client_ip && h.client_ip !== "direct" && <Badge>{h.client_ip === "cloudflare" ? "Cloudflare" : t("trustedProxiesShort")}</Badge>}
                        </div>
                      </Td>
                      <Td className="hidden whitespace-nowrap text-xs text-fg-muted xl:table-cell"><time dateTime={h.updated_at} title={fmtDateTime(h.updated_at, lang)}>{relTime(h.updated_at, lang)}</time></Td>
                      <Td>
                        <div className="flex items-center gap-2">
                          <Switch checked={h.enabled} onCheckedChange={(v) => toggle(h, v)} label={`${h.domains[0]} ${t("enabled")}`} disabled={rowAction.busy || !can} />
                          <span className="hidden text-xs text-fg-muted xl:inline">{h.enabled ? t("enabled") : t("disabled")}</span>
                        </div>
                      </Td>
                      <Td className="text-right">
                        <RowMenu label={t("actionsFor", { name: h.domains[0] })} items={[
                          { label: t("edit"), icon: Pencil, onSelect: () => open(h) },
                          { label: t("copyDomain"), icon: Copy, onSelect: async () => { if (await copyText(h.domains[0])) toast.success(t("copied")); else toast.error(t("copyFailed")); } },
                          ...(can && uaSt?.active && uaSt.mode === "auto" ? [{ label: t("uaDeactivate"), icon: ShieldOff, onSelect: () => deactivate(h.id) }] : []),
                          { label: t("delete"), icon: Trash2, danger: true, separatorBefore: true, onSelect: () => setDeleting(h) },
                        ]} />
                      </Td>
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        {list.pager && <Pagination {...list.pager} className="border-t border-line px-4 py-2.5" />}
      </Card>

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)} onSubmit={save} dirty={dirty} error={error} width="max-w-[38rem]"
        title={editing?.id ? t("editHost") : t("addHost")} description={t("hostSheetDesc")}
        footer={<><SheetCancel /><Button type="submit" variant="primary" loading={busy} disabled={!!noDomain || (!!req && !req.agree)}>{t("saveAndDeploy")}</Button></>}>
        {f && (<>
          {error && <div className="px-6 pt-5"><ErrorBox error={error} /></div>}
          {editingConsole && <div className="px-6 pt-5"><Callout tone="warn" icon={AlertTriangle} title={t("consoleHostTitle")}>{t("consoleHostEdit")}</Callout></div>}
          <FormSection title={t("secDomains")}>
            <Field label={t("domains")} required hint={t("domainsHint")} error={fieldErr(error, "domains")}>
              <TagInput label={t("domains")} value={f.domains} onChange={(v) => set({ domains: v })} placeholder="shop.example.com, *.example.com" invalid={!!fieldErr(error, "domains")} />
            </Field>
          </FormSection>

          <FormSection title={f.content === "page" ? t("spPage") : t("secForward")}>
            {showContent && (
              <Segmented label={t("spContent")} value={f.content ?? "forward"} onChange={(v) => set({ content: v })}
                options={[{ value: "forward", label: t("spForward") }, { value: "page", label: t("spPage") }]} />
            )}
            {f.content === "page" ? (<>
              <p className="text-xs leading-5 text-fg-subtle">{t("spPageDesc")}</p>
              <StaticPageFields value={pageOf(f.page)} onChange={(page) => set({ page })} error={error} host={f.domains[0] ?? ""} htmlMissing={!!editing?.htmlMissing} />
            </>) : (<>
              <Field label={t("scheme")}>
                <Segmented label={t("scheme")} value={f.forward_scheme as "http" | "https"} onChange={(v) => set({ forward_scheme: v, forward_port: f.forward_port === 80 && v === "https" ? 443 : f.forward_port === 443 && v === "http" ? 80 : f.forward_port })}
                  options={[{ value: "http", label: "http" }, { value: "https", label: "https" }]} />
              </Field>
              <div className="grid grid-cols-[1fr_7rem] gap-3">
                <IdField label={t("forwardHost")} required error={fieldErr(error, "forward_host")}>{(id) => <Input id={id} className="font-mono" value={f.forward_host} onChange={(e) => set({ forward_host: e.target.value })} placeholder="app / 10.0.0.12" invalid={!!fieldErr(error, "forward_host")} />}</IdField>
                <IdField label={t("forwardPort")} required error={fieldErr(error, "forward_port")}>{(id) => <NumberInput id={id} min={1} max={65535} value={f.forward_port} onChange={(v) => set({ forward_port: v })} />}</IdField>
              </div>
              {showPool && <PoolFields value={f.extra_targets ?? []} onChange={(v) => set({ extra_targets: v })} error={error} port={f.forward_port} />}
              {(f.forward_scheme === "https" || (f.locations ?? []).some((l) => l.forward_scheme === "https")) && (
                <BackendTlsFields value={f.backend_tls ?? legacyBackendTls} onChange={(backend_tls) => set({ backend_tls })} error={error} />
              )}
              {can && <ConnCheck scheme={f.forward_scheme} host={f.forward_host} port={f.forward_port} extra={(f.extra_targets ?? []).map((x) => ({ host: x.forward_host, port: x.forward_port }))} tls={f.backend_tls} />}
              {editing?.id != null && upErrById.has(editing.id) && <UpstreamCallout err={upErrById.get(editing.id)!} />}
              <SwitchRow label={t("websocket")} description={t("websocketDesc")} checked={f.websocket} onChange={(v) => set({ websocket: v })} />
            </>)}
          </FormSection>

          {showLocations && <LocationsFields value={f.locations ?? []} onChange={(v) => set({ locations: v })} error={error} isAdmin={isAdmin} can={can} tls={f.backend_tls} />}

          <FormSection title={t("secTls")}>
            <IdField label={t("certificate")} error={fieldErr(error, "certificate_id")}>
              {(id) => (
                <Select id={id} value={req ? "__new" : f.certificate_id ?? ""} onChange={(e) => {
                  const v = e.target.value;
                  if (v === "__new") setEditing((x) => (x ? { ...x, req: newReq(), form: { ...x.form, certificate_id: null } } : x));
                  else setEditing((x) => (x ? { ...x, req: null, form: { ...x.form, certificate_id: v ? Number(v) : null, ssl_forced: v ? x.form.ssl_forced : false, http3: v ? x.form.http3 : false } } : x));
                }}>
                  <option value="">{t("certNone")}</option>
                  {certs.data?.map((c) => <option key={c.id} value={c.id}>{c.name} · {c.domains.slice(0, 2).join(", ")}{c.status === "pending" ? ` (${t("certStatusPending")})` : c.status === "error" ? ` (${t("certError")})` : ""}</option>)}
                  <option value="__new">{t("newCertOption")}</option>
                </Select>
              )}
            </IdField>
            {req && (
              <div className="space-y-4 rounded-xl border border-brand/25 bg-brand/[0.04] p-4">
                <IdField label={t("acmeEmail")} required error={fieldErr(error, "certificate_request.email")}>
                  {(id) => <Input id={id} type="email" value={req.email} onChange={(e) => setReq({ email: e.target.value })} invalid={!!fieldErr(error, "certificate_request.email")} />}
                </IdField>
                <SwitchRow label={t("dnsChallenge")} description={wildcard ? t("dnsChallengeLocked") : t("dnsChallengeDesc")} checked={useDns} disabled={wildcard} onChange={(v) => setReq({ dns: v })} />
                {useDns ? (
                  <DnsFields providers={providers} value={req.dnsc} onChange={(dnsc) => setReq({ dnsc })} fieldError={(f) => fieldErr(error, `certificate_request.${f}`)} />
                ) : <p className="text-xs leading-5 text-fg-subtle">{t("httpChallengeHint")}</p>}
                {fieldErr(error, "certificate_request", "certificate_request.domains") && <p role="alert" className="text-xs text-danger">{fieldErr(error, "certificate_request", "certificate_request.domains")}</p>}
                <p className="text-xs leading-5 text-fg-subtle">{t("autoRenewNote")}</p>
                <label className="flex cursor-pointer items-center gap-2 text-sm">
                  <input type="checkbox" checked={req.agree} onChange={(e) => setReq({ agree: e.target.checked })} className="h-4 w-4 accent-[rgb(var(--brand-solid))]" />{t("agreeTos")}
                </label>
              </div>
            )}
            <div className="divide-y divide-line">
              <SwitchRow label={t("sslForced")} description={t("sslForcedDesc")} checked={f.ssl_forced} disabled={!hasCert} onChange={(v) => set({ ssl_forced: v })} />
              <SwitchRow label="HTTP/2" description={t("http2Desc")} checked={f.http2} disabled={!hasCert} onChange={(v) => set({ http2: v })} />
              {showHttp3 && <SwitchRow label="HTTP/3" description={t("http3Desc")} checked={!!f.http3} disabled={!hasCert} onChange={(v) => set({ http3: v })} />}
            </div>
            {showHttp3 && http3Notice(f.http3, net.data) && <Callout tone="warn" icon={AlertTriangle}>{t(http3Notice(f.http3, net.data)!)}</Callout>}
            {showHeaders && (
              <IdField label={t("secHeaders")} hint={t("secHeadersHint")} error={fieldErr(error, "security_headers")}>
                {(id) => (
                  <div className="space-y-2">
                    <Select id={id} value={f.security_headers ?? "off"} onChange={(e) => set({ security_headers: e.target.value as SecurityHeaders })}>
                      <option value="off">{t("shOff")}</option>
                      <option value="basic">{t("shBasic")}</option>
                      <option value="strict">{t("shStrict")}</option>
                    </Select>
                    <p className="text-xs leading-5 text-fg-subtle">{f.security_headers === "strict" ? t("shStrictDesc") : f.security_headers === "basic" ? t("shBasicDesc") : t("shOffDesc")}</p>
                  </div>
                )}
              </IdField>
            )}
          </FormSection>

          {showClientIp && (
            <FormSection title={t("secClientIp")} description={t("clientIpDesc")}>
              <Segmented label={t("secClientIp")} value={(f.client_ip ?? "direct") as ClientIPMode} onChange={(v) => set({ client_ip: v })}
                options={[{ value: "direct", label: t("ipDirect") }, { value: "cloudflare", label: "Cloudflare" }, { value: "trusted_proxies", label: t("ipTrusted") }]} />
              <p className="text-xs leading-5 text-fg-subtle">{f.client_ip === "cloudflare" ? t("ipCloudflareDesc") : f.client_ip === "trusted_proxies" ? t("ipTrustedDesc") : t("ipDirectDesc")}</p>
            </FormSection>
          )}

          {(showLimits || showLists || showLogin || showExploits) && (
            <FormSection title={t("secProtection")}>
              {showLimits && (
                <IdField label={t("rateLimitPolicy")} error={fieldErr(error, "rate_limit_id")}>
                  {(id) => (
                    <Select id={id} value={f.rate_limit_id ?? ""} onChange={(e) => set({ rate_limit_id: e.target.value ? Number(e.target.value) : null })}>
                      <option value="">{t("noneUnlimited")}</option>
                      {limits.data?.map((r) => <option key={r.id} value={r.id}>{r.name} · {rateLabel(r)}</option>)}
                    </Select>
                  )}
                </IdField>
              )}
              {showLimitPaths && <RateLimitPathsFields value={f.rate_limit_paths ?? []} onChange={(v) => set({ rate_limit_paths: v })} limits={limits.data ?? []} error={error} />}
              {(showLists || showLogin) && editing && (
                <div className="space-y-3">
                  <Field label={t("hlAccess")} error={fieldErr(error, "login")}>
                    <Segmented label={t("hlAccess")} value={gate} onChange={setGate} options={[
                      { value: "none", label: t("hlNone") },
                      ...(showLists ? [{ value: "basic" as const, label: t("hlBasic") }] : []),
                      ...(showLogin ? [{ value: "page" as const, label: t("hlPage") }] : []),
                    ]} />
                  </Field>
                  <p className="text-xs leading-5 text-fg-subtle">{gate === "basic" ? t("basicAuthProtectDesc") : gate === "page" ? t("hlPageDesc") : t("hlNoneDesc")}</p>
                  {gate === "page" && !hasCert && <Callout tone="warn" icon={AlertTriangle}>{t("hlNoHttps")}</Callout>}
                  {gate === "page" && login && <LoginFields value={login} onChange={setLogin} error={error} groups={signinGroups.data ?? []}
                    pinOpen={!!editing.pinOpen} onPinOpen={() => setEditing({ ...editing, pinOpen: true })} />}
                  {editing.auth.enabled && (
                    <div className="space-y-2 pl-1">
                      {editing.auth.users.map((u, i) => {
                        const setU = (p: Partial<AuthUser>) => setEditing({ ...editing, auth: { ...editing.auth, users: editing.auth.users.map((x, j) => (j === i ? { ...x, ...p } : x)) } });
                        return (
                          <div key={i} className="flex items-center gap-2">
                            <Input aria-label={t("username")} placeholder={t("username")} value={u.username} autoComplete="off" onChange={(e) => setU({ username: e.target.value })} />
                            <Input aria-label={t("password")} type="password" autoComplete="new-password" placeholder={u.existing && !u.password ? t("keepPassword") : t("password")}
                              value={u.password} onChange={(e) => setU({ password: e.target.value })} />
                            <IconButton label={t("remove")} onClick={() => setEditing({ ...editing, auth: { ...editing.auth, users: editing.auth.users.filter((_, j) => j !== i) } })}><X className="h-4 w-4" /></IconButton>
                          </div>
                        );
                      })}
                      <Button size="sm" onClick={() => setEditing({ ...editing, auth: { ...editing.auth, users: [...editing.auth.users, { username: "", password: "" }] } })}>
                        <UserPlus className="h-3.5 w-3.5" />{t("addUser")}
                      </Button>
                      {fieldErr(error, "basic_auth") && <p className="text-xs text-danger">{fieldErr(error, "basic_auth")}</p>}
                    </div>
                  )}
                </div>
              )}
              {showExploits && <SwitchRow label={t("blockExploits")} description={t("blockExploitsDesc")} checked={!!f.block_exploits} onChange={(v) => set({ block_exploits: v })} />}
              {showExploits && showExempt && f.block_exploits && (
                <ExploitExemptFields value={f.exploit_exempt ?? []} onChange={(v) => set({ exploit_exempt: v })} error={error} />
              )}
              {showBody && (
                <Field label={t("bodyInspection")} hint={t("bodyInspectionDesc")} error={fieldErr(error, "body_inspection")}>
                  <Segmented label={t("bodyInspection")} value={f.body_inspection ?? "off"} onChange={(v) => set({ body_inspection: v as "off" | "log" | "block" })}
                    options={[{ value: "off", label: t("bodyOff") }, { value: "log", label: t("bodyLog") }, { value: "block", label: t("bodyBlock") }]} />
                </Field>
              )}
              {showBody && (f.body_inspection ?? "off") !== "off" && (
                <IdField label={t("bodyMaxKb")} hint={t("bodyMaxKbHint")} error={fieldErr(error, "body_max_kb")}>
                  {(id) => <NumberInput id={id} min={16} max={8192} value={f.body_max_kb ?? 1024} onChange={(v) => set({ body_max_kb: v })} />}
                </IdField>
              )}
              {showBody && showOversize && f.body_inspection === "block" && (
                <Field label={t("bodyOversize")} hint={t("bodyOversizeDesc")} error={fieldErr(error, "body_oversize")}>
                  <Segmented label={t("bodyOversize")} value={f.body_oversize ?? "pass"} onChange={(v) => set({ body_oversize: v as "pass" | "block" })}
                    options={[{ value: "block", label: t("bodyOversizeBlock") }, { value: "pass", label: t("bodyOversizePass") }]} />
                </Field>
              )}
              {showBody && showOversize && f.body_inspection === "block" && (f.body_oversize ?? "pass") === "pass" && (
                <Callout tone="warn" icon={AlertTriangle}>{t("bodyOversizePassWarn")}</Callout>
              )}
              {showBody && showOversize && f.body_inspection === "block" && f.body_oversize === "block" && (
                <Field label={t("bodyOversizePaths")} hint={t("bodyOversizePathsHint")} error={fieldErr(error, "body_oversize_pass")}>
                  <TagInput label={t("bodyOversizePaths")} value={f.body_oversize_pass ?? []} onChange={(v) => set({ body_oversize_pass: v })} placeholder="/upload, /api/files"
                    invalid={!!fieldErr(error, "body_oversize_pass")} />
                </Field>
              )}
            </FormSection>
          )}

          {showUA && (
            <UnderAttackFields mode={f.under_attack ?? "off"} cfg={uaConfig(f.under_attack_config)} error={error} fakeBots={fakeBotsOf(f.fake_bots)}
              onChange={(mode, cfg) => set({ under_attack: mode, under_attack_config: cfg })}
              status={editing?.id ? uaOf(editing.id) : undefined} onDeactivate={() => editing?.id && deactivate(editing.id)} busy={rowAction.busy} can={can} />
          )}

          {showFakeBots && (
            <FakeBotsFields value={fakeBotsOf(f.fake_bots)} onChange={(v) => set({ fake_bots: v })} error={error} bots={botsSt.data} />
          )}

          <FormSection title={t("secWaitroom")}>
            <IdField label={t("waitroom")} error={fieldErr(error, "waitroom_id")}>
              {(id) => (
                <Select id={id} value={f.waitroom_id ?? ""} onChange={(e) => set({ waitroom_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">{t("noneNoWaiting")}</option>
                  {rooms.data?.map((r) => <option key={r.id} value={r.id}>{r.name}{r.enabled ? "" : ` (${t("disabled")})`}</option>)}
                </Select>
              )}
            </IdField>
            {f.waitroom_id != null && (
              <IdField label={t("waitroomPath")} hint={t("waitroomPathHint")} error={fieldErr(error, "waitroom_path")}>
                {(id) => <Input id={id} className="font-mono" value={f.waitroom_path} onChange={(e) => set({ waitroom_path: e.target.value })} placeholder="/" invalid={!!fieldErr(error, "waitroom_path")} />}
              </IdField>
            )}
          </FormSection>

          <FormSection title={t("secAdvanced")}>
            {showTuning && (<>
              <IdField label={t("maxUpload")} hint={t("maxUploadHint")} error={fieldErr(error, "max_upload_mb")}>
                {(id) => <NumberInput id={id} min={0} max={1048576} suffix="MB" placeholder="100" value={f.max_upload_mb ?? NaN} onChange={(v) => set({ max_upload_mb: Number.isFinite(v) ? v : null })} />}
              </IdField>
              <IdField label={t("upstreamTimeout")} hint={t("upstreamTimeoutHint")} error={fieldErr(error, "upstream_timeout_s")}>
                {(id) => <NumberInput id={id} min={1} max={86400} suffix="s" placeholder={f.websocket ? "3600" : "60"} value={f.upstream_timeout_s ?? NaN} onChange={(v) => set({ upstream_timeout_s: Number.isFinite(v) ? v : null })} />}
              </IdField>
              <SwitchRow label={t("gzip")} description={t("gzipDesc")} checked={f.gzip ?? true} onChange={(v) => set({ gzip: v })} />
            </>)}
            <IdField label={t("advanced")} hint={isAdmin ? t("advancedHint") : t("advancedAdminOnly")} error={fieldErr(error, "advanced_config")}>
              {(id) => <Textarea id={id} rows={7} spellCheck={false} readOnly={!isAdmin} className={cn("font-mono text-xs leading-5", !isAdmin && "bg-surface-2 text-fg-muted")} value={f.advanced_config} onChange={(e) => set({ advanced_config: e.target.value })} placeholder={"# proxy_set_header X-Foo bar;"} invalid={!!fieldErr(error, "advanced_config")} />}
            </IdField>
          </FormSection>

          <NotesSection value={f.notes ?? ""} onChange={(v) => set({ notes: v })} error={error} disabled={!can} />

          <FormSection title={t("status")}>
            <SwitchRow label={t("enabled")} description={t("hostEnabledDesc")} checked={f.enabled} onChange={(v) => set({ enabled: v })} />
          </FormSection>
        </>)}
      </Sheet>

      <ConfirmDialog open={!!deleting} onOpenChange={(o) => !o && setDeleting(null)} title={t("deleteHostTitle")} confirmLabel={t("delete")}
        description={t("confirmDelete")} onConfirm={remove}>
        {deleting && <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 font-mono text-xs">{deleting.domains.join(", ")}</div>}
        {deleting && servesConsole(deleting.domains) && <Callout tone="danger" icon={AlertTriangle} className="mt-3">{t("consoleHostDelete")}</Callout>}
      </ConfirmDialog>

      <ConfirmDialog open={!!disabling} onOpenChange={(o) => !o && setDisabling(null)} title={t("consoleHostDisableTitle")} confirmLabel={t("disable")}
        description={t("consoleHostDisable")} onConfirm={async () => { if (disabling) await toggle(disabling, false); }}>
        {disabling && <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 font-mono text-xs">{disabling.domains.join(", ")}</div>}
      </ConfirmDialog>
    </>
  );
}

/** Settings of the login page in front of the host (#294); the fields of the API's `login`. */
function LoginFields({ value: l, onChange, error, groups, pinOpen, onPinOpen }: {
  value: HostLogin; onChange: (v: HostLogin) => void; error: unknown; groups: SigninGroup[]; pinOpen: boolean; onPinOpen: () => void;
}) {
  const { t } = useI18n();
  const set = (p: Partial<HostLogin>) => onChange({ ...l, ...p });
  const hours = SESSION_HOURS.some(([h]) => h === l.session_hours) ? [] : [l.session_hours];
  return (
    <div className="space-y-4 rounded-xl border border-line bg-surface-2/40 p-4">
      <Field label={t("hlMode")} error={fieldErr(error, "login.mode")}>
        <Segmented label={t("hlMode")} value={l.mode || "pin"} onChange={(mode) => set({ mode })}
          options={[{ value: "pin", label: t("hlModePin") }, { value: "users", label: t("hlModeUsers") }]} />
      </Field>
      <p className="text-xs leading-5 text-fg-subtle">{l.mode === "users" ? t("hlModeUsersDesc") : t("hlModePinDesc")}</p>
      {l.mode === "users" ? (
        <Field label={t("hlGroups")} required hint={groups.length ? t("hlGroupsHint") : undefined} error={fieldErr(error, "login.group_ids")}>
          {groups.length ? (
            <MultiPicker label={t("hlGroups")} placeholder={t("siPickGroups")} options={groups.map((g) => ({ value: String(g.id), label: g.name, hint: t("siMembersN", { n: g.user_ids.length }) }))}
              value={l.group_ids.map(String)} onChange={(v) => set({ group_ids: v.map(Number) })} invalid={!!fieldErr(error, "login.group_ids")} />
          ) : <p className="text-xs leading-5 text-fg-subtle">{t("hlNoGroups")}</p>}
          <Link to="/signin-users" className="mt-1.5 inline-block text-xs text-brand hover:underline">{t("hlManageUsers")}</Link>
        </Field>
      ) : (
        <IdField label={t("hlPin")} required={!l.pin_set} hint={l.pin_set ? (pinOpen ? t("hlPinChangeHint") : undefined) : t("hlPinHint")} error={fieldErr(error, "login.pin")}>
          {(id) => l.pin_set && !pinOpen ? (
            <div className="space-y-2">
              <div className="flex items-center gap-2">
                <Badge tone={l.pin_short ? "warn" : "ok"} dot>{t("hlPinSet")}</Badge>
                <Button size="sm" onClick={onPinOpen}>{t("hlPinChange")}</Button>
              </div>
              {l.pin_short && <Callout tone="warn" icon={AlertTriangle}>{t("hlPinShort")}</Callout>}
            </div>
          ) : (
            <Input id={id} type="password" autoComplete="new-password" spellCheck={false} value={l.pin ?? ""} onChange={(e) => set({ pin: e.target.value })} invalid={!!fieldErr(error, "login.pin")} />
          )}
        </IdField>
      )}
      <IdField label={t("hlSession")} hint={t("hlSessionHint")} error={fieldErr(error, "login.session_hours")}>
        {(id) => (
          <Select id={id} value={l.session_hours} onChange={(e) => set({ session_hours: Number(e.target.value) })}>
            {SESSION_HOURS.map(([h, k]) => <option key={h} value={h}>{t(k)}</option>)}
            {hours.map((h) => <option key={h} value={h}>{t("hlHoursN", { n: h })}</option>)}
          </Select>
        )}
      </IdField>
      <Field label={t("hlExclude")} hint={t("hlExcludeHint")} error={fieldErr(error, "login.exclude_paths")}>
        <TagInput label={t("hlExclude")} value={l.exclude_paths} onChange={(v) => set({ exclude_paths: v })} placeholder="/api/webhook, /health" invalid={!!fieldErr(error, "login.exclude_paths")} />
      </Field>
      {l.mode === "users" && <SwitchRow label={t("hlPassUser")} description={t("hlPassUserDesc")} checked={l.pass_user} onChange={(v) => set({ pass_user: v })} />}
    </div>
  );
}

/** Further backends of the host (round-robin with the forward host above, same scheme). */
function PoolFields({ value, onChange, error, port }: { value: ProxyTarget[]; onChange: (v: ProxyTarget[]) => void; error: unknown; port: number }) {
  const { t } = useI18n();
  const setAt = (i: number, p: Partial<ProxyTarget>) => onChange(value.map((x, j) => (j === i ? { ...x, ...p } : x)));
  const err = (i: number, k: string) => fieldErr(error, `extra_targets[${i}].${k}`);
  return (
    <div className="space-y-3">
      {value.map((x, i) => (
        <div key={i} role="group" aria-label={t("poolBackend", { n: i + 2 })} className="grid grid-cols-[1fr_7rem_auto] items-start gap-3">
          <IdField label={t("poolBackend", { n: i + 2 })} required error={err(i, "forward_host")}>
            {(id) => <Input id={id} className="font-mono" value={x.forward_host} onChange={(e) => setAt(i, { forward_host: e.target.value })} placeholder="app2 / 10.0.0.13" invalid={!!err(i, "forward_host")} />}
          </IdField>
          <IdField label={t("forwardPort")} required error={err(i, "forward_port")}>
            {(id) => <NumberInput id={id} min={1} max={65535} value={x.forward_port} onChange={(v) => setAt(i, { forward_port: v })} />}
          </IdField>
          <IconButton label={t("poolRemove")} className="mt-6" onClick={() => onChange(value.filter((_, j) => j !== i))}><X className="h-4 w-4" /></IconButton>
        </div>
      ))}
      {fieldErr(error, "extra_targets") && <p role="alert" className="text-xs text-danger">{fieldErr(error, "extra_targets")}</p>}
      {value.length > 0 && <p className="text-xs leading-5 text-fg-subtle">{t("poolHint")}</p>}
      <Button size="sm" disabled={value.length + 1 >= MAX_TARGETS} onClick={() => onChange([...value, { forward_host: "", forward_port: value[value.length - 1]?.forward_port ?? port }])}>
        <Plus className="h-3.5 w-3.5" />{t("poolAdd")}
      </Button>
    </div>
  );
}
