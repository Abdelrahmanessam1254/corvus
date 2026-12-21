// Thin JSON client for the Corvus admin API.

export interface FieldError { field: string; code: string; message: string }

/** Error body of the admin API; every field is optional because a proxy in front may answer instead. */
export interface ErrorBody { message?: string; error?: string; fields?: FieldError[]; errors?: FieldError[]; output?: string; hint?: string; reason?: string }

export class ApiError extends Error {
  status: number;
  kind: string;
  fields: FieldError[];
  output?: string;
  /** Actionable hint code (components/ErrorHint.tsx), when the server recognised the cause. */
  hint?: string;
  /** Why the request could not be answered as asked (e.g. not_suggestable: "rule", "ban"). */
  reason?: string;
  constructor(status: number, body: ErrorBody | null | undefined) {
    super(body?.message ?? `HTTP ${status}`);
    this.status = status;
    this.kind = body?.error ?? "error";
    this.fields = body?.fields ?? body?.errors ?? [];
    this.output = body?.output;
    this.hint = body?.hint || undefined;
    this.reason = body?.reason || undefined;
  }
}

/** No answer at all from the server: fetch itself failed (server stopped or restarting, network
 *  lost, a proxy in front is down). Deliberately not an ApiError: App.tsx shows the sign-in form
 *  only for an ApiError below 500, and waits for the server on anything else. */
export class NetworkError extends Error {
  /** The browser's own error ("Failed to fetch", "Load failed", ...), kept for debugging. */
  cause: unknown;
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : "network error");
    this.name = "NetworkError";
    this.cause = cause;
  }
}

/** fetch that throws a NetworkError when the server cannot be reached. A request cancelled
 *  through an AbortSignal is passed on unchanged: the server was not the problem. */
export async function apiFetch(input: string, init?: RequestInit): Promise<Response> {
  try {
    return await fetch(input, init);
  } catch (e) {
    if (e instanceof Error && e.name === "AbortError") throw e;
    throw new NetworkError(e);
  }
}

/** The ApiError for a failed answer. A 401 means the session ended meanwhile (expired, signed out
 *  in another tab): App.tsx listens for corvus:unauthorized and shows the sign-in form. The login
 *  call itself answers 401 for a wrong password, which the login form shows on its own. Every
 *  request of the console goes through here, so none of them can miss the event. */
export function apiError(status: number, body: ErrorBody | null | undefined, path: string): ApiError {
  if (status === 401 && !path.startsWith("/api/auth/login")) window.dispatchEvent(new Event("corvus:unauthorized"));
  return new ApiError(status, body);
}

/** True when an endpoint is not (yet) implemented by the connected backend. */
export const isMissing = (e: unknown) => e instanceof ApiError && (e.status === 404 || e.status === 405 || e.status === 501);

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Corvus-Request"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await apiFetch(path, {
    method, headers, credentials: "same-origin", signal,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try { data = JSON.parse(text); } catch {
      // A non-JSON 2xx means the route is not an API route on this backend (e.g. SPA fallback): treat as missing.
      if (res.ok) throw new ApiError(404, { error: "not_json", message: "unexpected response" });
      data = { message: text.slice(0, 200) };
    }
  }
  if (!res.ok) throw apiError(res.status, data as ErrorBody | null, path);
  return data as T;
}

/** GET that returns raw text (CSV/JSON export). */
export async function getText(path: string): Promise<string> {
  const res = await apiFetch(path, { credentials: "same-origin" });
  const text = await res.text();
  if (!res.ok) {
    let b: ErrorBody | null = null;
    try { b = JSON.parse(text); } catch { /* not json */ }
    throw apiError(res.status, b, path);
  }
  return text;
}

/** Reads the filename parameter sent with a download. */
export function downloadFilename(disposition: string | null): string | null {
  const match = disposition?.match(/(?:^|;)\s*filename\s*=\s*(?:"([^"]+)"|([^";\s]+))\s*(?:;|$)/i);
  return match?.[1] ?? match?.[2] ?? null;
}

/** GET that returns a file and its server-supplied filename. */
export async function getBlob(path: string): Promise<{ blob: Blob; filename: string | null }> {
  const res = await apiFetch(path, { credentials: "same-origin" });
  if (!res.ok) {
    let body: ErrorBody | null = null;
    try { body = await res.json(); } catch { /* empty or not JSON */ }
    throw apiError(res.status, body, path);
  }
  return { blob: await res.blob(), filename: downloadFilename(res.headers.get("Content-Disposition")) };
}

/** Multipart POST (file upload) with the console's CSRF header; api below only sends JSON. */
export async function postForm<T>(path: string, form: FormData): Promise<T> {
  const res = await apiFetch(path, { method: "POST", body: form, credentials: "same-origin", headers: { "X-Corvus-Request": "1", Accept: "application/json" } });
  let data: unknown = null;
  try { data = await res.json(); } catch { /* empty or not JSON */ }
  if (!res.ok) throw apiError(res.status, data as ErrorBody | null, path);
  return data as T;
}

export const api = {
  get: <T>(p: string) => request<T>("GET", p),
  /** opts.signal cancels the request (an AbortError is thrown), e.g. a running impact preview. */
  post: <T>(p: string, b?: unknown, opts?: { signal?: AbortSignal }) => request<T>("POST", p, b ?? {}, opts?.signal),
  put: <T>(p: string, b: unknown) => request<T>("PUT", p, b),
  patch: <T>(p: string, b: unknown) => request<T>("PATCH", p, b),
  del: <T>(p: string) => request<T>("DELETE", p),
};

/** Extracts the deployed version number from a mutation response (`version` may be a number or a Version). */
export function deployedVersion(res: unknown): number | null {
  const v = (res as { version?: number | { id?: unknown } } | null | undefined)?.version;
  if (typeof v === "number") return v;
  if (v && typeof v === "object" && typeof v.id === "number") return v.id;
  return null;
}

export interface User {
  id: number; email: string; name: string; role: string; created_at?: string; last_login_at?: string; mfa_enabled?: boolean; disabled?: boolean;
  /** Linked to an SSO identity provider account (user list only). */
  sso_linked?: boolean;
}
export type LoginResult = User | { mfa_required: true; mfa_token: string };

export type ClientIPMode = "direct" | "cloudflare" | "trusted_proxies";
export type BodyOversize = "pass" | "block";
export type ExploitCategory = "traversal" | "dotfile" | "scanner" | "sqli" | "xss" | "lfi" | "php-cgi" | "php-code" | "log4shell";
/** path "" = the whole host. */
export interface ExploitExemption { category: ExploitCategory; path: string }

export interface ProxyHost {
  id: number; domains: string[]; forward_scheme: string; forward_host: string; forward_port: number;
  websocket: boolean; certificate_id: number | null; ssl_forced: boolean; http2: boolean;
  waitroom_id: number | null; waitroom_path: string; advanced_config: string; enabled: boolean;
  client_ip?: ClientIPMode; rate_limit_id?: number | null; access_list_id?: number | null; block_exploits?: boolean;
  /** Further rate limit policies for path prefixes (on top of rate_limit_id). */
  rate_limit_paths?: RateLimitPath[];
  body_inspection?: "off" | "log" | "block"; body_max_kb?: number;
  /** Bodies above body_max_kb: refused (with body inspection in block mode) or let through. */
  body_oversize?: BodyOversize;
  /** Path prefixes (uploads) where bodies above the limit pass even when refused elsewhere. */
  body_oversize_pass?: string[];
  /** Attack-pattern categories ("block exploits") not blocked, everywhere or under a path. */
  exploit_exempt?: ExploitExemption[];
  security_headers?: SecurityHeaders;
  /** null = global default (100 MB), 0 = unlimited. */
  max_upload_mb?: number | null;
  /** Upstream read/send timeout in seconds; null = default (60 s, WebSocket 1 h). */
  upstream_timeout_s?: number | null;
  /** Response compression (gzip; Brotli and Zstandard when CORVUS_COMPRESSION offers them). */
  gzip?: boolean;
  /** Also served over HTTP/3 (QUIC, UDP); needs a certificate. Unset = off. */
  http3?: boolean;
  /** Free text shown in the console only. */
  notes?: string;
  under_attack?: UnderAttackMode;
  under_attack_config?: UnderAttackConfig;
  /** Requests that claim a verified bot from outside its networks (unset = "off"). */
  fake_bots?: FakeBots;
  locations?: ProxyLocation[];
  /** Further backends, round-robin with forward_host/forward_port (the first one); same scheme. */
  extra_targets?: ProxyTarget[];
  /** Certificate check for HTTPS backends; omitted when saving = unchanged (new hosts: verify). */
  backend_tls?: BackendTLS;
  /** Read-only: usernames of the host's password protection (HTTP Basic auth). */
  basic_auth_users?: string[];
  /** "page": the host serves `page` instead of forwarding (forward_* optional). Default "forward". */
  content?: HostContent;
  page?: StaticPage;
  /** Login page in front of the host (#294). */
  login?: HostLogin;
  created_at: string; updated_at: string;
}

export type LoginMode = "pin" | "users";
/** Login page of a proxy host. pin is write-only (omitted or "" = unchanged); pin_set is read-only. */
export interface HostLogin {
  enabled: boolean; mode: LoginMode | ""; group_ids: number[]; session_hours: number; exclude_paths: string[]; pass_user: boolean;
  pin_set?: boolean; pin?: string;
  /** Read-only: the PIN was set when shorter PINs were accepted. */
  pin_short?: boolean;
}

/** A person who can sign in to the login page of proxy hosts (GET /api/signin-users). */
export interface SigninUser {
  id: number; username: string; totp_required: boolean; totp_enrolled: boolean; enabled: boolean; note: string;
  group_ids: number[]; last_login_at: string | null; created_at: string; updated_at: string;
  /** Until when the pending two-step enrolment code works (null: none issued). */
  enroll_code_expires?: string | null;
  /** Unused recovery codes. */
  recovery_codes_left?: number;
  /** A newly issued enrolment code: only in the answer that issued it. */
  enroll_code?: string;
}
/** A group of sign-in users; hosts = proxy hosts whose login page allows it. */
export interface SigninGroup { id: number; name: string; user_ids: number[]; hosts: number; created_at: string; updated_at: string }

export type HostContent = "forward" | "page";
export type PageTemplate = "parked" | "coming_soon" | "maintenance" | "custom";
/** Page of a proxy host in "page" mode: a built-in template (optional title/message) or custom HTML. */
export interface StaticPage {
  template: PageTemplate | ""; status: number; title: string; message: string;
  /** Custom HTML; empty in the host list (load the host to get it). Omitted on save = unchanged. */
  html: string;
  /** Read-only: size of the custom HTML (also in the list). */
  html_bytes?: number;
}

/** One more backend of a proxy host (see ProxyHost.extra_targets). */
export interface ProxyTarget { forward_host: string; forward_port: number }

/** How the gateway checks an HTTPS backend's certificate (store.BackendTLS). */
export interface BackendTLS {
  verify: boolean;
  /** Name expected in the certificate, also sent as SNI; "" = the forward host. */
  name: string;
  /** PEM CA bundle trusted instead of the public CAs; "" = public CAs. */
  ca: string;
}

/** Custom location of a proxy host: a path prefix routed to its own upstream. */
export interface ProxyLocation {
  path: string; forward_scheme: "http" | "https"; forward_host: string; forward_port: number;
  forward_path: string; advanced_config: string;
}

/** "Under attack" mode of a proxy host (gateway/lua/corvus/underattack.lua). */
export type UnderAttackMode = "off" | "on" | "auto";
export interface UnderAttackConfig {
  mode: "js" | "cookie"; difficulty: number; ttl_s: number; bind: "ip" | "ip_ua";
  rps: number; blocked_pct: number; window_s: number; duration_s: number;
  /** Parent domain the pass cookie is set for (optional): shared by hosts with the same setting. */
  cookie_domain?: string;
  /** Verified search engines and monitors skip the challenge (unset = on). */
  verified_bots?: boolean;
}

/** Requests that claim a verified bot's User-Agent from outside its networks. */
export type FakeBots = "off" | "log" | "challenge" | "block";

/** GET /api/bots: the verified-bot catalogue built into this version. */
export interface BotInfo {
  id: string; name: string; category: "search" | "monitoring" | string; tokens: string[];
  networks_v4: number; networks_v6: number; rdns: string[];
}
export interface BotsStatus {
  generated: string; age_days: number; max_age_days: number; stale: boolean; bots: BotInfo[];
  settings: { reverse_dns: boolean };
  /** The gateway's resolver (CORVUS_RESOLVER); the reverse DNS check needs an IP address. */
  resolver: string; resolver_usable: boolean; error?: string;
}
/** Behaviour scenarios (ADR-007): GET /api/scenarios. */
export type ScenarioMode = "off" | "simulate" | "on";
export interface ScenarioNumbers { threshold: number; window_s: number; duration_s: number }
export interface ScenarioSettings extends ScenarioNumbers { id: string; mode: ScenarioMode }
export interface ScenarioCounts { sim_24h: number; sim_7d: number; on_24h: number; on_7d: number; dropped_24h: number; errors_24h: number }
export interface ScenarioSample { scenario: string; key: string; host: string; n: number; window_s: number; paths: string[]; t: string; mode: "sim" | "on" }
export interface Scenario {
  id: string; key: string; name: string; exception_id: string; match: string; count: string; defaults: ScenarioNumbers;
  settings: ScenarioSettings; stats: ScenarioCounts; samples: ScenarioSample[];
}
export interface ScenarioLimits { threshold: [number, number]; window_s: [number, number]; duration_s: [number, number] }
export interface ScenariosStatus {
  scenarios: Scenario[]; autoban_enabled: boolean; limits: ScenarioLimits;
  evictions: Record<string, number>; errors: Record<string, number>; hits: Record<string, Record<string, number>>;
  evictions_24h: number; dropped_24h: number; errors_24h: number;
  last_poll: string | null; poll_error?: string;
}
/** GET /api/under-attack */
export interface UnderAttackStatus {
  host_id: number; host: string; mode: "on" | "auto"; active: boolean; since?: string; until?: string; reason?: string;
}

/** Why a forward target can't be reached: "Check connection" and the gateway log. */
export type ConnFailKind = "dns" | "refused" | "timeout" | "unreachable" | "tls" | "certificate" | "other";

/** POST /api/proxy-hosts/check: the forward target tried the way the gateway reaches it. */
export interface ConnCheckResult {
  ok: boolean; kind?: ConnFailKind; message?: string; target: string; address?: string; addresses?: string[]; time_ms: number;
  /** Several backends (extra_targets sent): the result of each one, in order; ok above only when all work. */
  targets?: ConnCheckResult[];
}

/** GET /api/upstream-errors: a proxy host's latest failure to reach its upstream (last 15 minutes). */
export interface UpstreamError {
  host_id: number; at: string; kind: ConnFailKind; upstream?: string; message: string;
  /** Backend pools: the host's number of backends, and whether all of them were failing (none left to try). */
  backends?: number; all_down?: boolean;
}

/** Security header preset of a proxy host (gateway/lua/corvus/headers.lua). */
export type SecurityHeaders = "off" | "basic" | "strict";

export type RedirectScheme = "auto" | "http" | "https";
export interface RedirectionHost {
  id: number; domains: string[]; forward_scheme: RedirectScheme; forward_domain: string; http_code: number; preserve_path: boolean;
  certificate_id: number | null; ssl_forced: boolean; http2: boolean; block_exploits: boolean; advanced_config: string; enabled: boolean;
  notes?: string; created_at: string; updated_at: string;
}

/** TCP/UDP port forwarding (GET /api/streams). */
export interface Stream {
  id: number; incoming_port: number; tcp_forwarding: boolean; udp_forwarding: boolean; forward_host: string; forward_port: number;
  certificate_id: number | null; enabled: boolean; notes?: string; created_at: string; updated_at: string;
  /** PROXY protocol on the TCP listener: accept it (trusted sources on the Network page) / send it to the upstream. */
  proxy_protocol_in?: boolean; proxy_protocol_out?: boolean;
  /** Banned clients are not refused on this stream (bans apply by default). */
  ignore_bans?: boolean;
  /** Connections refused from banned addresses since corvus-control started (list only). */
  ban_rejects?: number;
}

export interface LiveStats { name: string; available: boolean; active: number; waiting: number; capacity: number }

export interface Waitroom {
  id: number; name: string; enabled: boolean; capacity: number; active_ttl: number; grant_ttl: number;
  queue_ttl: number; refresh: number; admit_rate: number; fail_mode: "open" | "closed";
  max_queue?: number; max_new_per_ip?: number; bind_ip?: boolean;
  created_at: string; updated_at: string; live?: LiveStats;
}

export interface Certificate {
  id: number; name: string; kind: "selfsigned" | "custom" | "acme" | string; domains: string[]; not_after: string; created_at: string;
  status?: "valid" | "pending" | "error"; last_error?: string; last_error_hint?: string; auto_renew?: boolean; challenge?: string; dns_credential_id?: number;
}

/** Saved DNS-01 provider credential; the secret is never returned. */
export interface DnsCredential { id: number; name: string; provider: string; used_by: number; created_at: string; updated_at: string }

export interface Version {
  id: number; created_at: string; created_by: number | null; email: string; status: string; message: string;
  test_output: string; rollback_of: number | null; dir: string; config_rev: number;
  /** made by the control plane (fallback, safe mode): the stored settings are tried again at the next start */
  automatic: boolean;
}

export interface DeploymentPage { versions: Version[]; dirty: boolean; total?: number; limit?: number; offset?: number }

export interface AuditEntry { id: number; ts: string; email: string; action: string; target: string; detail: unknown; ip: string }

export interface TrafficSummary {
  range: string; requests: number; rps: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; error_rate: number;
  p50: number; p95: number; p99: number; bytes_out: number; blocked: number; queued: number; unique_ips: number;
}

export interface Overview {
  proxy_hosts: number; proxy_hosts_enabled: number; waitrooms: number; certificates: number;
  active_version: Version | null; dirty: boolean; redis: boolean; redis_scripting?: boolean; redis_error?: string; rooms: LiveStats[]; version: string;
  /** error: why the gateway is down (set only while it is not running).
   *  log_dropped_*: access log records the gateway could not deliver to corvus-control
   *  (their security events were not counted), in the last hour and since it started. */
  gateway?: { running: boolean; uptime_s?: number; error?: string; log_dropped_1h?: number; log_dropped_total?: number };
  traffic?: TrafficSummary | null;
  certificates_expiring?: number;
  /** A newer Corvus release (checked on GitHub by the server), or null. */
  update?: { version: string; url: string } | null;
}

export interface RateLimit {
  id: number; name: string; requests_per_second: number; burst: number; max_connections: number; status_code: number;
  dry_run: boolean; exempt_cidrs: string[]; enabled: boolean; hosts?: number;
  /** > 0: the rate is per minute (requests_per_second is then 0). Absent from servers before it existed. */
  requests_per_minute?: number;
  /** nodelay: requests within the burst are served at once; delay: the first burst_delay of them, the others slowed down to the rate. */
  burst_mode?: "nodelay" | "delay"; burst_delay?: number;
}

/** A further rate limit policy for the requests of a proxy host under a path prefix. */
export interface RateLimitPath { path: string; rate_limit_id: number }

/** Extra gateway listeners that expect a PROXY protocol header (ports 80/443 are unchanged).
 *  trusted: tunnels / load balancers whose header is believed (not the X-Forwarded-For trusted proxies). */
export interface ProxyProtocolSettings { enabled: boolean; http_port: number; https_port: number; trusted?: string[] }

export interface NetworkSettings {
  trusted_proxies: string[]; real_ip_header: string; real_ip_headers?: string[]; mask_ips?: boolean;
  /** Addresses allowed to reach the admin console (empty = any). */
  admin_allow?: string[];
  proxy_protocol?: ProxyProtocolSettings;
  cloudflare?: { ipv4: number; ipv6: number; updated_at?: string; source?: "builtin" | "remote" };
  /** Read-only, from the gateway's environment: HTTP/3 allowed (CORVUS_HTTP3) and the UDP port announced. */
  http3?: { enabled: boolean; port: number };
  /** Read-only: the response compression algorithms offered (CORVUS_COMPRESSION). */
  compression?: string[];
}

/** Basic-auth credential set (IP allow/deny moved to security rules). */
export interface AccessList {
  id: number; name: string;
  users: { username: string; password?: string }[]; hosts?: number;
}

export type RuleField =
  | "ip.src" | "ip.country" | "http.host" | "http.path" | "http.path_normalized" | "http.query" | "http.query_decoded"
  | "http.query_arg" | "http.body_arg" | "http.method"
  | "http.user_agent" | "http.user_agent_list" | "http.referer" | "http.header" | "http.scheme" | "http.body" | "http.body_state";
export type RuleOperator =
  | "in" | "not_in" | "eq" | "ne" | "contains" | "not_contains" | "starts_with" | "ends_with"
  | "matches" | "not_matches" | "exists" | "not_exists";
export interface RuleCondition { field: RuleField; name?: string; operator: RuleOperator; value: string[]; ci?: boolean }
export type RuleAction = "block" | "allow" | "log" | "challenge" | "skip";
/** Rule event actions: rule actions plus the outcome of a challenge answer. */
export type RuleEventAction = RuleAction | "challenge_pass" | "challenge_fail";
export type ChallengeMode = "js" | "cookie";
export type ChallengeBind = "ip" | "ip_ua";
export interface SecurityRule {
  id: number; name: string; description: string; enabled: boolean; position: number;
  action: RuleAction; status_code: number; skip_basic_auth: boolean;
  challenge_mode: ChallengeMode; challenge_difficulty: number; challenge_ttl_s: number; challenge_bind: ChallengeBind;
  /** Action "skip": checks left out ("challenge", "exploits[:category]", "body[:signature]"). */
  skip?: string[];
  scope: "all" | "hosts"; host_ids: number[];
  expression: { groups: RuleCondition[][] };
  hits_24h?: number; last_hit_at?: string | null; created_at?: string; updated_at?: string;
}
export interface RuleEvent {
  t: number | string; rule_id: number; rule: string; action: RuleEventAction; host: string; ip: string;
  country?: string; method?: string; path?: string; ua?: string; status?: number;
}
export interface GeoipStatus { available: boolean; source?: string; updated_at?: string | null; ranges?: number; error?: string; error_hint?: string; attribution?: string }
export type ListKind = "ip" | "user_agent";
/** A list for security rules: IPs/CIDRs or User-Agent substrings; optionally fed from a URL (then read-only). */
export interface IpList {
  id: number; name: string; description: string; kind?: ListKind; items: string[]; rules?: number; exceptions?: number; created_at?: string; updated_at?: string;
  /** Number of entries; IP lists fed from a URL keep their entries in a range file (items is empty). */
  item_count?: number; range_count?: number; data_hash?: string; data_missing?: boolean;
  source_url?: string; refresh_s?: number; fetched_at?: string | null; checked_at?: string | null; fetch_error?: string; fetch_error_hint?: string; fetch_warning?: string;
}

/** GET /api/ip-lists/{id}/entries: a bounded preview (file-backed lists: merged ranges). */
export interface IpListEntries { entries: string[]; total: number; ranges: number; truncated: boolean; missing?: boolean }
/** GET /api/ip-lists/{id}/check?ip= */
export interface IpListCheck { ip: string; match: boolean; range?: string; missing?: boolean }

export interface TimePoint {
  t: number | string; requests: number; s2xx: number; s3xx: number; s4xx: number; s5xx: number; blocked: number;
  p50: number; p95: number; p99: number; bytes_out: number;
}
export interface Timeseries { step_s: number; points: TimePoint[] }
export interface HostTraffic { host: string; requests: number; rps: number; s4xx: number; s5xx: number; error_rate: number; p95: number; bytes_out: number; blocked: number }
export interface PathTraffic { host: string; path: string; requests: number; errors: number; p95: number }
export interface LogLine {
  ts: number | string; host: string; method: string; path: string; status: number; rt_ms: number; bytes: number; ip: string; wr?: string; ua?: string; rule?: string;
  // traffic sources: referrer origin (scheme://host only) and UTM values
  ref?: string; utm_source?: string; utm_medium?: string; utm_campaign?: string;
  // 1.11.0: rule is the attack-pattern category, kept under its old name (same as exploit)
  exploit?: string; body?: string; rl?: string; sec_rule?: string; ban?: string;
  /** Request id: the reference block and challenge pages show. */
  rid?: string;
  /** Security exceptions and skip rules the request used: "<flags>:<source>><skip>;…". */
  exc?: string;
  /** Verified-bot verdict "<v|f|u|p>:<id>" (verified, fake, unknown, pending). */
  bot?: string;
  /** The check that decided a refused or challenged request (1.12.0), e.g. "exploits:sqli",
   *  "body:php-object@header", "rule:7"; see lib/verdict.ts. */
  why?: string;
}
export type EventKind = "rate_limited" | "blocked_exploit" | "server_error" | "waitroom_queue" | "waitroom_fail"
  | "exploit_detected" | "blocked_rule" | "rule_logged" | "blocked_body" | "body_detected" | "banned" | "rate_limit_dry_run"
  | "challenge_issued" | "challenge_passed" | "challenge_failed"
  | "login_required" | "login_succeeded" | "login_failed" | "login_limited" | "login_totp" | "login_enroll"
  | "blocked_bot" | "bot_fake" | "bot_verified_pass" | "bot_retry";
export interface TrafficEvent { ts: number | string; kind: EventKind; host: string; path: string; ip: string; count: number }

export interface NpmPreview {
  proxy_hosts: { npm_id: number; domains: string[]; forward?: string; conflict?: string | boolean; warnings?: string[] }[];
  redirection_hosts?: { npm_id: number; domains: string[]; forward?: string; conflict?: string | boolean; warnings?: string[] }[];
  streams?: { npm_id: number; incoming_port: number; forward_host: string; forward_port: number; tcp_forwarding: boolean; udp_forwarding: boolean; conflict?: string | boolean; warnings?: string[] }[];
  certificates: { npm_id: number; name?: string; nice_name?: string; domains?: string[]; warnings?: string[] }[];
  access_lists: { npm_id: number; name?: string }[];
  unknown_hosts?: { mode: "not_found" | "close" | "redirect"; redirect_url: string };
  warnings: string[];
}

export interface MfaSetup { secret: string; otpauth_url: string; qr_png: string }

export type AlertSeverity = "info" | "warning" | "critical";
export type AlertKind = "slack" | "mattermost" | "discord" | "teams" | "telegram" | "webhook";
export interface AlertChannel {
  id: number; name: string; kind: AlertKind; enabled: boolean; min_severity: AlertSeverity; events: string[]; target_hint?: string;
  username?: string; channel?: string; has_secret?: boolean; created_at?: string; updated_at?: string;
}
export interface AlertRuleCfg { enabled: boolean; severity: AlertSeverity; threshold?: number; window_s?: number; min_requests?: number }
export interface AlertSettings { cooldown_s: number; send_resolved: boolean; language: "ko" | "en"; public_url: string; rules: Record<string, AlertRuleCfg> }
export interface AlertRuleInfo { id: string; default: AlertRuleCfg; params: string[]; unit?: string }
export interface AlertHistoryItem {
  id: number; ts: number | string; rule: string; severity: AlertSeverity; status: "firing" | "resolved" | "test"; key: string; title: string; message: string;
  results?: { channel_id: number; channel: string; ok: boolean; error?: string; hint?: string }[];
}
export interface AlertActive { rule: string; key: string; severity: AlertSeverity; title: string; subject?: string; text?: string; since: number | string }
