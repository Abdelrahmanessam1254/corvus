// Dashboard and traffic monitor with traffic data. The console runs without a gateway here,
// so the statistics endpoints are answered by the test (page.route); everything else is the
// real server. Checks the charts' text alternatives and keyboard access, the live-updating
// views, tabs, the log table and the event list.
import type { Page } from "@playwright/test";
import { dialog, expect, expectToast, gotoPage, snap, test } from "./fixtures";

const now = Date.UTC(2026, 11, 2, 12, 0, 0);
const points = Array.from({ length: 30 }, (_, i) => ({
  t: new Date(now - (29 - i) * 10_000).toISOString(), requests: 100 + i * 3, s2xx: 80 + i * 2, s3xx: 10, s4xx: 8 + (i % 3), s5xx: i % 5 === 0 ? 4 : 1,
  blocked: i % 4, queued: i % 2, p50: 20 + i, p95: 120 + i * 2, p99: 400 + i * 5, bytes_out: 50_000 + i * 1000,
}));
const summary = { range: "15m", requests: 4350, rps: 18.7, avg_rps: 14.5, s2xx: 3300, s3xx: 300, s4xx: 270, s5xx: 480, error_rate: 0.11, p50: 34, p95: 178, p99: 1545, bytes_out: 1_930_000_000, blocked: 45, queued: 15, unique_ips: 212 };
const hosts = [
  { host: "app.example.com", requests: 3000, rps: 12.1, s4xx: 200, s5xx: 450, error_rate: 0.15, p95: 210, bytes_out: 1_200_000_000, blocked: 40 },
  { host: "intranet.example.com", requests: 1350, rps: 6.6, s4xx: 70, s5xx: 30, error_rate: 0.02, p95: 95, bytes_out: 730_000_000, blocked: 5 },
];
const paths = [
  { host: "app.example.com", path: "/api/orders", requests: 1200, errors: 300, p95: 420 },
  { host: "app.example.com", path: "/", requests: 900, errors: 2, p95: 80 },
  { host: "intranet.example.com", path: "/wiki/Start", requests: 400, errors: 0, p95: 60 },
];
const logs = { items: Array.from({ length: 12 }, (_, i) => ({
  ts: new Date(now - i * 1500).toISOString(), host: i % 3 ? "app.example.com" : "intranet.example.com", method: ["GET", "POST", "DELETE"][i % 3], path: `/api/orders/${i}?page=${i}`,
  status: [200, 301, 404, 502, 403, 429][i % 6], rt_ms: 12 + i * 31, bytes: 512 * (i + 1), ip: `203.0.113.${i + 1}`, ua: "Mozilla/5.0 (X11; Linux x86_64) Test", ...(i % 4 === 0 ? { rule: "Admin paths from office only", wr: "main-sale" } : {}),
  ...(i % 5 === 0 ? { ref: "https://news.example.org", utm_source: "newsletter", utm_medium: "email", utm_campaign: "winter" } : {}),
})) };
const kinds = ["rate_limited", "blocked_exploit", "server_error", "waitroom_queue", "waitroom_fail", "exploit_detected", "blocked_rule", "rule_logged", "blocked_body", "body_detected", "banned", "rate_limit_dry_run",
  "challenge_issued", "challenge_passed", "challenge_failed", "login_required", "login_succeeded", "login_failed", "login_limited", "login_totp", "login_enroll"];
const events = kinds.map((kind, i) => ({ ts: new Date(now - i * 60_000).toISOString(), kind, host: "app.example.com", path: `/p/${i}`, ip: `198.51.100.${i + 1}`, count: i + 1, rule: "Admin paths from office only" }));

async function withTraffic(page: Page) {
  let n = 0;
  await page.route("**/api/traffic/summary*", (r) => r.fulfill({ json: { ...summary, requests: summary.requests + n++ } }));
  await page.route("**/api/traffic/timeseries*", (r) => r.fulfill({ json: { step_s: 10, points } }));
  await page.route("**/api/traffic/hosts*", (r) => r.fulfill({ json: hosts }));
  await page.route("**/api/traffic/top-paths*", (r) => r.fulfill({ json: paths }));
  await page.route("**/api/traffic/logs*", (r) => (/format=/.test(r.request().url()) ? r.fulfill({ body: "ts,host,method,path,status\n", contentType: "text/csv" }) : r.fulfill({ json: logs })));
  await page.route("**/api/traffic/events*", (r) => r.fulfill({ json: events }));
  await page.route("**/api/overview", async (r) => {
    const res = await r.fetch();
    const o = await res.json();
    await r.fulfill({ json: { ...o, traffic: summary, redis: true, gateway: { running: true, uptime_s: 86_400 }, certificates_expiring: 1,
      rooms: [{ id: 1, name: "main-sale", available: true, active: 240, capacity: 300, queued: 57, waiting: 57, admitted: 1000 }] } });
  });
}

test("dashboard with traffic: charts have text alternatives and can be read with the keyboard", async ({ page, a11y }) => {
  await withTraffic(page);
  await gotoPage(page, "/", "Dashboard");
  const chart = page.getByRole("img", { name: /Live traffic chart/ });
  await expect(chart).toBeVisible();
  // the name carries the time span and each series' latest and highest value
  await expect(chart).toHaveAccessibleName(/2xx: latest 138, highest 138/);
  await expect(chart).toHaveAccessibleName(/5xx: latest 1, highest 4/);
  await snap(page, "dashboard-traffic");
  await a11y("dashboard-traffic");

  // arrow keys move the crosshair; the value is announced through a live region
  await chart.focus();
  await page.keyboard.press("End");
  const live = page.locator("main [role=status][aria-live=polite]").filter({ hasText: /2xx 138/ });
  await expect(live).toBeAttached();
  await page.keyboard.press("ArrowLeft");
  await expect(page.locator("main [role=status][aria-live=polite]").filter({ hasText: /2xx 136/ })).toBeAttached();
  await page.keyboard.press("Home");
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("Escape");
  // pointer users get the same values in the tooltip
  await chart.hover({ position: { x: 200, y: 80 } });
  await expect(page.getByRole("main").getByText("2xx").first()).toBeVisible();
  await page.mouse.move(0, 0);

  // range: radio group; the gauge of an access queue has a name
  await page.getByRole("radio", { name: "5m", exact: true }).click();
  await page.getByRole("radio", { name: "1h", exact: true }).click();
  await expect(page.getByRole("main").getByRole("img", { name: /%/ }).first()).toBeVisible();
  await expect(page.getByRole("main")).toContainText("main-sale");
});

test("dashboard updates in place without stealing focus or flooding screen readers", async ({ page }) => {
  await withTraffic(page);
  await page.clock.install();
  await gotoPage(page, "/");
  const link = page.getByRole("main").getByRole("link", { name: "View all" }).first();
  await link.focus();
  const before = await page.getByRole("main").innerText();
  await page.clock.runFor(31_000); // several polling rounds
  await expect(link, "focus stays where the user put it while data refreshes").toBeFocused();
  expect(before.length).toBeGreaterThan(100);
  // the numbers that refresh every few seconds are not inside an assertive or polite live region
  const noisy = await page.evaluate(() => [...document.querySelectorAll("main [aria-live], main [role=status], main [role=alert]")].map((e) => (e as HTMLElement).innerText.trim()).filter((s) => /req\/s|Requests/.test(s)));
  expect(noisy, "KPI tiles are not announced on every refresh").toEqual([]);
});

test("traffic monitor: overview, host filter, live switch", async ({ page, a11y }) => {
  await withTraffic(page);
  await gotoPage(page, "/traffic", "Traffic monitor");
  await expect(page.getByRole("img", { name: /Requests by status chart/ })).toBeVisible();
  await expect(page.getByRole("img", { name: /Response latency chart/ })).toHaveAccessibleName(/p95: latest/);
  await expect(page.getByRole("img", { name: /2xx 3,?300/ })).toBeVisible(); // status share bar
  await a11y("traffic-overview");
  await snap(page, "traffic-overview");

  // a row of the host table filters by host: reachable and operable from the keyboard
  const hostRow = page.getByRole("row").filter({ hasText: "intranet.example.com" }).first();
  await hostRow.getByRole("button", { name: "intranet.example.com" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Host")).toHaveValue("intranet.example.com");
  await page.getByLabel("Host").selectOption({ label: "All hosts" });
  for (const r of ["5m", "1h", "6h", "24h", "15m"]) await page.getByRole("radiogroup", { name: "Range" }).getByRole("radio", { name: r, exact: true }).click();
  const liveSwitch = page.getByRole("switch", { name: "Live" });
  await liveSwitch.focus();
  await page.keyboard.press("Space");
  await expect(liveSwitch).not.toBeChecked();
  await page.keyboard.press("Space");
});

test("traffic monitor: request logs and events", async ({ page, a11y }) => {
  await withTraffic(page);
  await gotoPage(page, "/traffic?tab=logs&range=1h&q=orders");
  await expect(page.getByRole("tab", { name: "Request logs" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("searchbox")).toHaveValue("orders");
  await expect(page.getByRole("main").getByRole("row").nth(1)).toBeVisible();
  await a11y("traffic-logs");
  await snap(page, "traffic-logs");
  // a log row opens its details from a button in the row (Enter / Space) and closes again
  const first = page.getByRole("main").getByRole("row").nth(1);
  const toggle = first.getByRole("button", { name: /Details/ });
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await toggle.focus();
  await page.keyboard.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("main")).toContainText("User-Agent");
  await snap(page, "traffic-log-open");
  await a11y("traffic-log-details", { themes: ["light"] });
  const copy = page.getByRole("button", { name: /^Copy:/ }).first();
  await copy.click();
  await expectToast(page, /Copied to clipboard|copy to the clipboard/); // the copy has finished (without clipboard permission it selects a helper field)
  await expect(copy).toBeFocused(); // and focus is back on the button
  await toggle.focus();
  await page.keyboard.press("Space");
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await first.getByRole("cell").nth(3).click(); // anywhere on the row with the pointer
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await page.getByLabel("Status", { exact: true }).selectOption({ index: 2 });
  await page.getByLabel("Rows").selectOption({ index: 1 });
  await page.getByRole("searchbox").fill("203.0.113");
  const dl = page.waitForEvent("download");
  await page.getByRole("button", { name: "CSV" }).click();
  await (await dl).cancel();
  await page.getByRole("button", { name: "JSON" }).click();
  await page.getByRole("button", { name: "Combined" }).click();

  // tabs with the arrow keys
  await page.getByRole("tab", { name: "Request logs" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Events" })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("main .skeleton")).toHaveCount(0);
  await expect(page.getByRole("tabpanel")).toContainText("app.example.com");
  await a11y("traffic-events");
  await snap(page, "traffic-events");
  await page.getByLabel("Event type").selectOption({ index: 3 });
  await page.getByLabel("Event type").selectOption({ index: 0 });
  await page.keyboard.press("Home").catch(() => undefined);
  await page.getByRole("tab", { name: "Events" }).focus();
  await page.keyboard.press("Home");
  await expect(page.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("End");
  await expect(page.getByRole("tab", { name: "Events" })).toHaveAttribute("aria-selected", "true");
});

test("security rule events and alert history with data", async ({ page, a11y }) => {
  const ruleEvents = Array.from({ length: 8 }, (_, i) => ({ t: new Date(now - i * 30_000).toISOString(), rule_id: 1, rule: "Admin paths from office only", action: ["block", "challenge", "allow", "log"][i % 4], host: "app.example.com", ip: `203.0.113.${i}`, country: ["KR", "US", "DE", ""][i % 4], method: "GET", path: `/admin/${i}`, ua: "curl/8.5.0", status: 403 }));
  await page.route("**/api/security-rules/events*", (r) => r.fulfill({ json: ruleEvents }));
  await gotoPage(page, "/security-rules");
  await page.getByRole("tab", { name: "Rule events" }).click();
  await expect(page.getByRole("main").getByRole("row").nth(1)).toBeVisible();
  await a11y("rule-events-data");
  await snap(page, "rule-events-data");
  // a wide table scrolls inside its own region, which can be focused to scroll with the keyboard
  await page.setViewportSize({ width: 700, height: 720 });
  const scroller = page.locator("main .overflow-x-auto").first();
  if (await scroller.evaluate((e) => e.scrollWidth > e.clientWidth + 1)) await expect(scroller).toHaveAttribute("tabindex", "0");
  await a11y("rule-events-narrow", { themes: ["light"] });
  await page.setViewportSize({ width: 1280, height: 720 });

  const rules = ["high_error_rate", "ban_spike", "cert_expiring", "gateway_down", "upstream_down", "waitroom_full"];
  const history = rules.map((rule, i) => ({ id: i + 1, ts: new Date(now - i * 3_600_000).toISOString(), rule, severity: ["critical", "warning", "info"][i % 3], status: ["firing", "resolved", "test"][i % 3],
    key: i % 2 ? "198.51.100.9" : "app.example.com", title: `Example alert ${i}`, message: `Value ${12.5 + i} is over the threshold 10`,
    results: i % 2 ? [{ channel_id: 1, channel: "ops-alerts", ok: true }] : [{ channel_id: 1, channel: "ops-alerts", ok: false, error: "connection refused", hint: "check the webhook URL" }] }));
  const active = rules.slice(0, 3).map((rule, i) => ({ rule, key: "app.example.com", severity: ["critical", "warning", "info"][i], title: `Active alert ${i}`, subject: "app.example.com", text: "5xx ratio 12.5%", since: new Date(now - i * 600_000).toISOString() }));
  await page.route("**/api/alerts/history*", (r) => r.fulfill({ json: history }));
  await page.route("**/api/alerts/active", (r) => r.fulfill({ json: active }));
  // the dashboard lists what is firing
  await gotoPage(page, "/");
  await expect(page.getByRole("main")).toContainText("Active alert 0");
  await a11y("dashboard-alerts");
  await gotoPage(page, "/alerts");
  await snap(page, "alerts-active");
  await a11y("alerts-active");
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.locator("main .skeleton")).toHaveCount(0);
  await snap(page, "alerts-history-data");
  await a11y("alerts-history-data");
  const more = page.getByRole("main").getByRole("button", { name: /^Details: Example alert 0/ });
  await more.focus();
  await page.keyboard.press("Enter");
  await expect(more).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("main")).toContainText("Value 12.5 is over the threshold 10");
  await a11y("alerts-history-open", { themes: ["light"] });
  await page.getByRole("searchbox").first().fill("ban").catch(() => undefined);
});

// ADR-010 M2: the decision panel of a refused request, the suggestion dialog and the impact preview.
const RID = "0123456789abcdef0123456789abcdef";
const refused = { ts: new Date(now).toISOString(), host: "app.example.com", method: "GET", path: "/search/42/find", status: 403, rt_ms: 1, bytes: 100, ip: "203.0.113.9", ua: "Mozilla/5.0", exploit: "sqli", why: "exploits:sqli", rid: RID };
const ruled = { ...refused, path: "/admin", why: "rule:7", exploit: undefined, rid: "fedcba9876543210fedcba9876543210" };
const suggestion = {
  detection: "exploits:sqli", category: "cat:sqli", host_id: 1, host: "app.example.com", method: "GET", path: "/search/42/find", pattern: "^/search/[^/]+/find$",
  client: "203.0.113.9", network: "203.0.113.0/24", warnings: [], name: "GET /search/42/find: exploits:sqli", review_at: new Date(now + 90 * 86_400_000).toISOString(), ref: RID, status: 403, ts: now / 1000,
};
const preview = (attack: boolean) => ({
  log_mode: "notable", warnings: [],
  preview: { from: new Date(now - 7 * 86_400_000).toISOString(), to: new Date(now).toISOString(), files: 7, scanned: 1200, in_scope: 9, skipped: 9, refused: 9, clients: 5,
    later_banned: attack ? 2 : 0, other_detections: attack ? 1 : 0, attack_clients: attack ? 2 : 0, attack_share: attack ? 0.4 : 0, attack_warning: attack, approx: ["raw_path"],
    samples: [{ ts: now / 1000, host: "app.example.com", method: "GET", path: "/search/42/find", status: 403, ip: "203.0.113.9", detection: "exploits:sqli", rid: RID }], elapsed_ms: 40 },
});

test("traffic monitor: decision panel, create an exception from a refused request, impact preview", async ({ page, a11y }) => {
  await withTraffic(page);
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [refused, ruled] } }));
  await page.route("**/api/security-exceptions/suggest", (r) => r.fulfill({ json: { suggestion, source: "recent", input: {}, item: refused } }));
  let previews = 0;
  const previewBodies: unknown[] = [];
  await page.route("**/api/security-exceptions/preview", async (r) => {
    previews++;
    previewBodies.push(r.request().postDataJSON());
    if (previews === 2) { await new Promise((res) => setTimeout(res, 1500)); return r.fulfill({ json: preview(false) }).catch(() => undefined); }
    return r.fulfill({ json: preview(previews === 1) });
  });
  let saved: Record<string, unknown> | null = null;
  await page.route("**/api/security-exceptions", (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    saved = r.request().postDataJSON();
    return r.fulfill({ status: 201, json: { id: 9, ...saved } });
  });
  await gotoPage(page, "/traffic?tab=logs");
  const rows = page.getByRole("main").getByRole("row");
  await rows.nth(1).getByRole("button", { name: /Details/ }).click();
  const panel = page.getByRole("region", { name: "Decision" });
  await expect(panel).toContainText("Refused: the attack pattern SQL injection was found in the request line.");
  await a11y("traffic-decision", { themes: ["light"] });
  await panel.getByRole("button", { name: "Create exception…" }).click();

  const dlg = page.getByRole("dialog");
  await expect(dlg).toContainText("Anyone sending GET /search/42/find to app.example.com skips the SQL injection check.");
  // the preview runs once on its own and shows the attack warning
  await expect(dlg).toContainText("This looks like attack traffic");
  await expect(dlg).toContainText("40%");
  await expect(dlg).toContainText("Approximate:");
  expect(previews).toBe(1);
  expect(previewBodies[0]).toMatchObject({ skips: ["exploits:sqli"], host_ids: [1] });
  await snap(page, "exception-suggest");
  await a11y("exception-suggest", { themes: ["light"] });
  // a narrower client changes the scope and runs the preview again, which can be cancelled
  await dlg.getByRole("radio", { name: "203.0.113.0/24" }).click();
  await expect(dlg).toContainText("Only 203.0.113.0/24");
  await expect(dlg.getByRole("status").filter({ hasText: "Reading the stored request log" })).toBeVisible();
  await dlg.getByRole("button", { name: "Cancel" }).first().click();
  await expect(dlg.getByRole("button", { name: "Preview impact" })).toBeVisible();
  // the reason is required
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  await expect(dlg).toContainText("Give a reason.");
  await dlg.getByLabel(/Reason/).fill("search form sends SQL-like words");
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  await expect(dlg).toBeHidden();
  expect(saved).toMatchObject({
    reason: "search form sends SQL-like words", scope: "hosts", host_ids: [1], skips: ["exploits:sqli"], origin: { kind: "suggest", ref: RID },
    match: { groups: [[{ field: "http.path_normalized", operator: "eq", value: ["/search/42/find"] }, { field: "http.method", operator: "in", value: ["GET"] }, { field: "ip.src", operator: "in", value: ["203.0.113.0/24"] }]] },
  });

  // a request a security rule refused: no suggestion, a link to the rule instead
  await rows.filter({ hasText: "/admin" }).first().getByRole("button", { name: /Details/ }).click();
  const second = page.getByRole("region", { name: "Decision" }).last();
  await expect(second).toContainText("Refused by security rule #7.");
  await expect(second.getByRole("link", { name: "Open Security rules" })).toBeVisible();
  await expect(second.getByRole("button", { name: "Create exception…" })).toHaveCount(0);
});

test("traffic monitor: a viewer sees the decision but no Create exception button", async ({ page }) => {
  await withTraffic(page);
  await page.route("**/api/auth/me", async (r) => {
    const res = await r.fetch();
    await r.fulfill({ json: { ...(await res.json()), role: "viewer" } });
  });
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [refused] } }));
  await gotoPage(page, "/traffic?tab=logs");
  await page.getByRole("main").getByRole("row").nth(1).getByRole("button", { name: /Details/ }).click();
  await expect(page.getByRole("region", { name: "Decision" })).toContainText("SQL injection");
  await expect(page.getByRole("button", { name: "Create exception…" })).toHaveCount(0);
});

test("traffic monitor: an event opens the request log for its client", async ({ page }) => {
  await withTraffic(page);
  await gotoPage(page, "/traffic?tab=events");
  await page.getByRole("button", { name: "Show requests" }).first().click();
  await expect(page.getByRole("tab", { name: "Request logs" })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("searchbox")).toHaveValue("198.51.100.1");
});

// Every kind of decision the panel names: from the "why" field (1.12.0) and, for older
// records without it, from the other fields; and why no exception is offered.
test("traffic monitor: the decision panel names every kind of decision", async ({ page }) => {
  await withTraffic(page);
  const base = { ts: new Date(now).toISOString(), host: "app.example.com", method: "GET", status: 403, rt_ms: 1, bytes: 100, ip: "203.0.113.20", ua: "Mozilla/5.0" };
  const rid = (i: number) => `${i.toString(16).padStart(2, "0")}${"a".repeat(30)}`;
  const cases: { line: Record<string, unknown>; text: string | RegExp; why?: string | RegExp; link?: string; create?: boolean }[] = [
    { line: { path: "/v/passed", status: 200 }, text: "Passed every check and went to the backend." },
    { line: { path: "/v/excepted", status: 200, exc: "e:3>exploits:sqli" }, text: /skipped by a security exception/ },
    { line: { path: "/v/logged-only", why: "-", exploit: "sqli" }, text: "Corvus did not stop it: the status code came from the backend." },
    { line: { path: "/v/banned", ban: "b" }, text: "Refused: the client is banned.", why: "Bans are managed on Bans.", link: "Open Bans" },
    { line: { path: "/v/rule-block", sec_rule: "12:block" }, text: "Refused by security rule #12.", link: "Open Security rules" },
    { line: { path: "/v/rule-check", sec_rule: "12:challenge" }, text: "Security rule #12 asked for a browser check.", why: /turned off in the host settings/ },
    { line: { path: "/v/fake-bot", sec_rule: "bot:block" }, text: /claimed to be a search engine bot/, why: /turned off in the host settings/ },
    { line: { path: "/v/bot-check", sec_rule: "bot:challenge" }, text: /fake search engine bot, so a browser check/ },
    { line: { path: "/v/bot-retry", sec_rule: "ua:bot_retry" }, text: /told an unverified bot to come back later/ },
    { line: { path: "/v/ua-check", sec_rule: "ua:challenge" }, text: "Under-attack mode asked for a browser check." },
    { line: { path: "/v/old-exploit", exploit: "xss", rid: rid(1) }, text: "Refused: the attack pattern XSS was found in the request line.", create: true },
    { line: { path: "/v/old-header", body: "header:php-object:block", rid: rid(2) }, text: "Refused: the signature PHP object injection was found in a request header.", create: true },
    { line: { path: "/v/old-large", body: "too-large:block", rid: rid(3) }, text: "Refused: the body is larger than the inspection limit.", create: true },
    { line: { path: "/v/login", status: 302, sec_rule: "login:required" }, text: "The host's login page asked for a sign-in." },
    { line: { path: "/v/rate", status: 429, rl: "REJECTED" }, text: "Refused: over the rate limit." },
    { line: { path: "/v/queue", status: 503, wr: "queue" }, text: "Held by the waiting room." },
    { line: { path: "/v/budget", status: 429 }, text: "Refused: the client used up its inspection budget." },
    { line: { path: "/v/decoded", why: "exploits:sqli@decoded" }, text: /found in the decoded request target/, why: /no request reference/ },
    { line: { host: "root.example.com", path: "/", why: "exploits:sqli", rid: rid(4) }, text: /SQL injection/, why: /never suggested for the path \// },
    { line: { path: `/v/long/${"a".repeat(200)}`, why: "exploits:sqli", rid: rid(5) }, text: /SQL injection/, why: /path was cut when it was logged/ },
    { line: { path: "/v/evasion", why: "body:multipart-anomaly", rid: rid(6) }, text: /attempt to evade inspection \(Malformed multipart\)/, why: "Evasion detection is never skipped." },
    { line: { path: "/v/encoded", why: "body:encoded", rid: rid(7) }, text: /body could not be inspected/, create: true },
    { line: { path: "/v/garbled", why: "<b>x</b>" }, text: "The recorded decision could not be read: <b>x</b>" },
  ];
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: cases.map((c) => ({ ...base, ...c.line })) } }));
  await gotoPage(page, "/traffic?tab=logs");
  const rows = page.getByRole("main").getByRole("row");
  for (const c of cases) {
    const marker = c.line.host === "root.example.com" ? "root.example.com" : String(c.line.path).slice(0, 20);
    await rows.filter({ hasText: marker }).first().getByRole("button", { name: /Details/ }).click();
    const panel = page.getByRole("region", { name: "Decision" });
    await expect(panel, marker).toContainText(c.text);
    if (c.why) await expect(panel, marker).toContainText(c.why);
    if (c.link) await expect(panel.getByRole("link", { name: c.link })).toBeVisible();
    await expect(panel.getByRole("button", { name: "Create exception…" }), marker).toHaveCount(c.create ? 1 : 0);
  }
});

// The suggestion dialog when there is nothing to suggest, when the request is not found or
// the search timed out, and when corvus-control fails.
test("traffic monitor: Create exception… when no exception can be suggested", async ({ page }) => {
  await withTraffic(page);
  const answers: Record<string, { status: number; json: unknown }> = {
    ["1".repeat(32)]: { status: 422, json: { error: "not_suggestable", reason: "rule", message: "not suggestable" } },
    ["2".repeat(32)]: { status: 404, json: { error: "not_found", message: "not found" } },
    ["3".repeat(32)]: { status: 504, json: { error: "timeout", message: "took too long" } },
    ["4".repeat(32)]: { status: 500, json: { error: "internal", message: "the request log could not be read" } },
  };
  const items = Object.keys(answers).map((rid, i) => ({ ...refused, path: `/s/${i + 1}/find`, rid }));
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items } }));
  await page.route("**/api/security-exceptions/suggest", (r) => {
    const a = answers[(r.request().postDataJSON() as { rid: string }).rid];
    return r.fulfill({ status: a.status, json: a.json });
  });
  await gotoPage(page, "/traffic?tab=logs");
  const rows = page.getByRole("main").getByRole("row");
  const expected = [
    "A security rule decided this request. Edit the rule instead.",
    "This reference is not in the recent log",
    "The search took too long.",
    "the request log could not be read",
  ];
  for (const [i, text] of expected.entries()) {
    await rows.filter({ hasText: `/s/${i + 1}/find` }).first().getByRole("button", { name: /Details/ }).click();
    await page.getByRole("region", { name: "Decision" }).getByRole("button", { name: "Create exception…" }).click();
    const dlg = page.getByRole("dialog").first();
    await expect(dlg).toContainText(`Reference ${items[i].rid}`);
    await expect(dlg).toContainText(text);
    // nothing to save or to continue with
    await expect(dlg.getByRole("button", { name: "Save & deploy" })).toBeDisabled();
    await expect(dlg.getByRole("button", { name: "Open in editor" })).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(dlg).toBeHidden();
  }
});

// A signature found in a header with no pattern, category or client to widen to; the preview
// busy, then off, then failing, then partial; the confirmation the console asks for.
test("traffic monitor: Create exception… with warnings, preview states and confirmations", async ({ page }) => {
  await withTraffic(page);
  const rid = "5".repeat(32);
  const line = { ...refused, path: "/upload/form", why: "body:too_large", exploit: undefined, rid };
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [line] } }));
  const sg = { ...suggestion, detection: "body:too_large", where: "header", category: undefined, pattern: undefined, client: undefined, network: undefined,
    path: "/upload/form", method: "POST", name: "POST /upload/form: body:too_large", ref: rid };
  await page.route("**/api/security-exceptions/suggest", (r) => r.fulfill({ json: { suggestion: sg, source: "recent", input: {}, item: line } }));
  let previews = 0;
  await page.route("**/api/security-exceptions/preview", (r) => {
    previews++;
    if (previews === 1) return r.fulfill({ status: 409, json: { error: "busy", message: "busy" } });
    if (previews === 2) return r.fulfill({ status: 409, json: { error: "history_off", message: "off" } });
    if (previews === 3) return r.fulfill({ status: 500, json: { error: "internal", message: "the preview failed" } });
    const p = preview(false);
    return r.fulfill({ json: { ...p, log_mode: "all", preview: { ...p.preview, skipped: 0, refused: 0, truncated: "time", clients_capped: true, approx: ["header", "path_cut"], samples: [] } } });
  });
  const saves: Record<string, unknown>[] = [];
  await page.route("**/api/security-exceptions", (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    const b = r.request().postDataJSON() as Record<string, unknown>;
    saves.push(b);
    return r.fulfill({ status: 201, json: { id: 10, ...b } });
  });
  await gotoPage(page, "/traffic?tab=logs");
  await page.getByRole("main").getByRole("row").nth(1).getByRole("button", { name: /Details/ }).click();
  await page.getByRole("region", { name: "Decision" }).getByRole("button", { name: "Create exception…" }).click();
  const dlg = page.getByRole("dialog").first();
  await expect(dlg).toContainText("Anyone sending POST /upload/form to app.example.com skips the Refusing bodies over the inspection limit check.");
  await expect(dlg).toContainText("No path segment looks like an id, so no pattern is offered.");
  await expect(dlg).toContainText("The signature was found in a header.");
  await expect(dlg.getByRole("radio", { name: "no pattern" })).toBeDisabled();
  await expect(dlg.getByRole("radio", { name: "no category" })).toBeDisabled();
  await expect(dlg.getByRole("radio", { name: "This address" })).toBeDisabled();
  await expect(dlg.getByRole("radio", { name: "This network" })).toBeDisabled();
  await expect(dlg).toContainText("Body off");
  // the first, automatic preview finds another one running; then the log is off; then it fails
  await expect(dlg).toContainText("Another preview is running. Try again in a moment.");
  await dlg.getByRole("button", { name: "Preview impact" }).click();
  await expect(dlg).toContainText("Storing the request log is turned off");
  await dlg.getByRole("button", { name: "Preview impact" }).click();
  await expect(dlg).toContainText("the preview failed");
  // any method: a new scope, a new preview, which would have skipped nothing
  await dlg.getByRole("switch", { name: "Only POST requests" }).click();
  await expect(dlg).toContainText("/upload/form (any method)");
  await expect(dlg).toContainText("In the last 7 days this exception would not have skipped any check.");
  await expect(dlg).toContainText("Stopped after 5 seconds: the counts are partial.");
  await expect(dlg).toContainText("Too many clients: only some were counted.");
  await expect(dlg).toContainText("header conditions were taken as met");
  await expect(dlg).not.toContainText("keeps notable requests only");
  expect(previews).toBe(4);
  // the review date can be cleared
  await dlg.getByLabel("Review on").fill("");
  await dlg.getByLabel(/Reason/).fill("uploads of the form are large on purpose");
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  // body inspection off: confirmed first
  const confirm = dialog(page);
  await expect(confirm).toHaveAccessibleName(/turns off broad protection/);
  await expect(confirm).toContainText("Body off");
  await confirm.getByRole("button", { name: "Confirm and save" }).click();
  await expect(dlg).toBeHidden();
  expect(saves).toHaveLength(1);
  expect(saves[0]).toMatchObject({ confirm: ["body_off"], skips: ["body:too_large"], review_at: null });
  expect((saves[0].match as { groups: { field: string }[][] }).groups[0].map((c) => c.field)).toEqual(["http.path_normalized"]);
});

// corvus-control asks for a confirmation the console did not ask for: asked now, then sent along.
test("traffic monitor: Create exception… asks for the confirmation corvus-control wants", async ({ page }) => {
  await withTraffic(page);
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [refused] } }));
  await page.route("**/api/security-exceptions/suggest", (r) => r.fulfill({ json: { suggestion, source: "recent", input: {}, item: refused } }));
  await page.route("**/api/security-exceptions/preview", (r) => r.fulfill({ json: preview(false) }));
  const saves: Record<string, unknown>[] = [];
  await page.route("**/api/security-exceptions", (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    const b = r.request().postDataJSON() as Record<string, unknown>;
    saves.push(b);
    if (saves.length === 1) return r.fulfill({ status: 422, json: { error: "validation", message: "confirm", fields: [{ field: "confirm", code: "confirm_required", message: "all_hosts" }] } });
    return r.fulfill({ status: 201, json: { id: 11, ...b } });
  });
  await gotoPage(page, "/traffic?tab=logs");
  await page.getByRole("main").getByRole("row").nth(1).getByRole("button", { name: /Details/ }).click();
  await page.getByRole("region", { name: "Decision" }).getByRole("button", { name: "Create exception…" }).click();
  const dlg = page.getByRole("dialog").first();
  await expect(dlg).toContainText("Checks it would have skipped");
  await dlg.getByLabel(/Reason/).fill("search form sends SQL-like words");
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  const confirm = dialog(page);
  await expect(confirm).toContainText("All hosts");
  await confirm.getByRole("button", { name: "Confirm and save" }).click();
  await expect(dlg).toBeHidden();
  expect(saves).toHaveLength(2);
  expect(saves[0]).toMatchObject({ confirm: [] });
  expect(saves[1]).toMatchObject({ confirm: ["all_hosts"], reason: "search form sends SQL-like words" });
});

// After the console's own confirmation (body inspection off) corvus-control wants one more
// (all hosts): the second confirmation is asked, not dropped, and both are sent.
test("traffic monitor: Create exception… asks again when corvus-control wants more after the console's confirmation", async ({ page }) => {
  await withTraffic(page);
  const rid = "6".repeat(32);
  const line = { ...refused, path: "/upload/big", why: "body:too_large", exploit: undefined, rid };
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [line] } }));
  const sg = { ...suggestion, detection: "body:too_large", category: undefined, pattern: undefined, path: "/upload/big", method: "POST", name: "POST /upload/big: body:too_large", ref: rid };
  await page.route("**/api/security-exceptions/suggest", (r) => r.fulfill({ json: { suggestion: sg, source: "recent", input: {}, item: line } }));
  await page.route("**/api/security-exceptions/preview", (r) => r.fulfill({ json: preview(false) }));
  const saves: Record<string, unknown>[] = [];
  await page.route("**/api/security-exceptions", (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    const b = r.request().postDataJSON() as Record<string, unknown>;
    saves.push(b);
    if (!(b.confirm as string[]).includes("all_hosts")) return r.fulfill({ status: 422, json: { error: "validation", message: "confirm", fields: [{ field: "confirm", code: "confirm_required", message: "all_hosts" }] } });
    return r.fulfill({ status: 201, json: { id: 12, ...b } });
  });
  await gotoPage(page, "/traffic?tab=logs");
  await page.getByRole("main").getByRole("row").nth(1).getByRole("button", { name: /Details/ }).click();
  await page.getByRole("region", { name: "Decision" }).getByRole("button", { name: "Create exception…" }).click();
  const dlg = page.getByRole("dialog").first();
  await expect(dlg).toContainText("Checks it would have skipped");
  await dlg.getByLabel(/Reason/).fill("large uploads on purpose");
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  const first = dialog(page);
  await expect(first).toContainText("Body off");
  await first.getByRole("button", { name: "Confirm and save" }).click();
  const second = dialog(page);
  await expect(second).toContainText("All hosts");
  // cancelling the second one keeps the sheet open with nothing saved; saving again asks again
  await second.getByRole("button", { name: "Cancel" }).click();
  await expect(dlg).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(1);
  expect(saves).toHaveLength(1);
  await dlg.getByRole("button", { name: "Save & deploy" }).click();
  await dialog(page).getByRole("button", { name: "Confirm and save" }).click();
  await expect(dialog(page)).toContainText("All hosts");
  await dialog(page).getByRole("button", { name: "Confirm and save" }).click();
  await expect(dlg).toBeHidden();
  expect(saves).toHaveLength(3);
  expect(saves[0]).toMatchObject({ confirm: ["body_off"] });
  expect(saves[1]).toMatchObject({ confirm: ["body_off"] });
  expect(saves[2]).toMatchObject({ confirm: ["body_off", "all_hosts"], reason: "large uploads on purpose" });
});

// Widen the suggestion (pattern, whole category, this address) and continue in the full
// editor, which runs the impact preview on demand.
test("traffic monitor: a widened suggestion continues in the exception editor", async ({ page }) => {
  await withTraffic(page);
  await page.route("**/api/traffic/logs*", (r) => r.fulfill({ json: { items: [refused] } }));
  await page.route("**/api/security-exceptions/suggest", (r) => r.fulfill({ json: { suggestion, source: "recent", input: {}, item: refused } }));
  const bodies: Record<string, unknown>[] = [];
  await page.route("**/api/security-exceptions/preview", (r) => {
    bodies.push(r.request().postDataJSON());
    return r.fulfill({ json: preview(false) });
  });
  await gotoPage(page, "/traffic?tab=logs");
  await page.getByRole("main").getByRole("row").nth(1).getByRole("button", { name: /Details/ }).click();
  await page.getByRole("region", { name: "Decision" }).getByRole("button", { name: "Create exception…" }).click();
  const dlg = page.getByRole("dialog").first();
  await expect(dlg).toContainText("Checks it would have skipped");
  await dlg.getByRole("radio", { name: "^/search/[^/]+/find$" }).click();
  await dlg.getByRole("radio", { name: "Whole category: SQL injection" }).click();
  await dlg.getByRole("radio", { name: "203.0.113.9" }).click();
  await expect(dlg).toContainText("Only 203.0.113.9, sending GET ^/search/[^/]+/find$ to app.example.com, skips the SQL injection check.");
  // each change of the scope runs the preview again, with the scope as it is now
  await expect.poll(() => JSON.stringify(bodies.at(-1))).toContain('"ip.src"');
  expect(bodies.at(-1)).toMatchObject({ skips: ["cat:sqli"], match: { groups: [[{ field: "http.path_normalized", operator: "matches", value: ["^/search/[^/]+/find$"] }, { field: "http.method" }, { field: "ip.src", value: ["203.0.113.9"] }]] } });
  await dlg.getByRole("button", { name: "Open in editor" }).click();

  await expect(page).toHaveURL(/\/security-exceptions$/);
  const ed = dialog(page);
  await expect(ed.getByRole("textbox", { name: "Name", exact: true })).toHaveValue(suggestion.name);
  await expect(ed.getByRole("checkbox", { name: /cat:sqli/ })).toBeChecked();
  const before = bodies.length;
  await ed.getByRole("button", { name: "Preview impact" }).click();
  await expect(ed).toContainText("Checks it would have skipped");
  await expect(ed).toContainText("keeps notable requests only");
  await ed.getByText("1 examples").click();
  await expect(ed.getByRole("cell", { name: "203.0.113.9" })).toBeVisible();
  expect(bodies.length).toBe(before + 1);
  expect(bodies.at(-1)).toMatchObject({ skips: ["cat:sqli"], origin: { kind: "suggest", ref: RID } });
});
