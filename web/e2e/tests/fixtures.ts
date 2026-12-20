// Shared fixtures: statement coverage collection (Istanbul counters of the instrumented
// build), the axe-core check used on every screen, and small keyboard / API helpers.
import { test as base, expect, type APIRequestContext, type Locator, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import libCoverage from "istanbul-lib-coverage";
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const tmp = fileURLToPath(new URL("../.tmp/", import.meta.url));
const coverage = libCoverage.createCoverageMap({});
const axeLog: { screen: string; theme: string; rule: string; impact: string | null | undefined; help: string; nodes: string[] }[] = [];

function addCoverage(json: string) {
  try { coverage.merge(JSON.parse(json)); } catch { /* page closed while reporting */ }
}

/** WCAG 2.0 / 2.1 level A and AA rules. */
const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
/** AXE_REPORT_ONLY=1 records violations (.tmp/axe-*.json) without failing: used for the audit baseline. */
const reportOnly = process.env.AXE_REPORT_ONLY === "1";

/** `media`: switch with prefers-color-scheme (the gateway's own pages) instead of the console's class. */
export type A11y = (screen: string, o?: { themes?: ("light" | "dark")[]; exclude?: string[]; media?: boolean }) => Promise<void>;

export const test = base.extend<{ a11y: A11y }>({
  context: async ({ context }, use) => {
    await context.exposeBinding("__corvusSaveCoverage", (_src, json: string) => addCoverage(json));
    // A full page load (sign-in, reload) starts the counters again: hand them over first.
    await context.addInitScript(() => {
      addEventListener("pagehide", () => {
        const c = (window as any).__coverage__;
        if (c) (window as any).__corvusSaveCoverage?.(JSON.stringify(c));
      });
    });
    await use(context);
    for (const p of context.pages()) {
      const json = await p.evaluate(() => JSON.stringify((window as any).__coverage__ ?? null)).catch(() => "null");
      if (json !== "null") addCoverage(json);
    }
    mkdirSync(`${tmp}coverage`, { recursive: true });
    writeFileSync(`${tmp}coverage/worker-${process.pid}.json`, JSON.stringify(coverage.toJSON()));
    if (axeLog.length || reportOnly) {
      mkdirSync(`${tmp}axe`, { recursive: true });
      writeFileSync(`${tmp}axe/worker-${process.pid}.json`, JSON.stringify(axeLog, null, 1));
    }
  },

  // A full page load starts the counters again, and the pagehide hand-over above does not
  // always arrive before the page is gone: read them before every load the test asks for.
  page: async ({ page }, use) => {
    const collect = async () => {
      const json = await page.evaluate(() => JSON.stringify((window as any).__coverage__ ?? null)).catch(() => "null");
      if (json !== "null") addCoverage(json);
    };
    const goto = page.goto.bind(page);
    const reload = page.reload.bind(page);
    page.goto = async (...a: Parameters<Page["goto"]>) => { await collect(); return goto(...a); };
    page.reload = async (...a: Parameters<Page["reload"]>) => { await collect(); return reload(...a); };
    await use(page);
  },

  a11y: async ({ page }, use, testInfo) => {
    await use(async (screen, o = {}) => {
      for (const theme of o.themes ?? (["light", "dark"] as const)) {
        // a toast on its way out is half transparent: let it go first
        await expect(page.locator('[data-sonner-toast][data-removed="true"]')).toHaveCount(0).catch(() => undefined);
        if (o.media) await page.emulateMedia({ colorScheme: theme });
        else await setTheme(page, theme);
        let b = new AxeBuilder({ page }).withTags(TAGS);
        for (const sel of o.exclude ?? []) b = b.exclude(sel);
        const res = await b.analyze();
        for (const v of res.violations) {
          axeLog.push({ screen, theme, rule: v.id, impact: v.impact, help: v.help, nodes: v.nodes.map((n) => `${n.target.join(" ")} :: ${n.failureSummary ?? ""}`.slice(0, 600)) });
        }
        if (!reportOnly) {
          const brief = res.violations.map((v) => `${v.id} (${v.impact}): ${v.help}\n    ${v.nodes.map((n) => n.target.join(" ")).join("\n    ")}`).join("\n");
          expect.soft(brief, `axe-core: ${screen} [${theme}] (${testInfo.title})`).toBe("");
        }
      }
      if (o.media) await page.emulateMedia({ colorScheme: "light" });
      else await setTheme(page, "light");
    });
  },
});

export { expect };

/** Every route of the console (web/src/components/layout/Shell.tsx). */
export const SCREENS = [
  "/", "/proxy-hosts", "/redirection-hosts", "/streams", "/waitrooms", "/traffic", "/rate-limits", "/security-rules", "/security-exceptions", "/behaviour", "/ip-lists", "/signin-users",
  "/bans", "/certificates", "/network", "/settings/pages", "/deployments", "/audit", "/alerts", "/users", "/settings/sso", "/settings/tokens",
  "/settings/retention", "/import", "/account",
];

export const ADMIN = { email: "admin@example.com", name: "Ada Admin", password: "correct horse battery staple 42" };

/** Switches the colour scheme the way lib/theme.tsx does (class on <html>). */
export async function setTheme(page: Page, theme: "light" | "dark") {
  const changed = await page.evaluate((dark) => {
    const el = document.documentElement;
    if (el.classList.contains("dark") === dark) return false;
    el.classList.toggle("dark", dark);
    return true;
  }, theme === "dark");
  if (changed) await page.waitForTimeout(200); // colour transitions
}

/** JSON API call with the console's CSRF header (the page's session cookie is shared). */
export async function apiCall<T = any>(req: APIRequestContext, method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: string, data?: unknown, okStatuses?: number[]): Promise<T> {
  const res = await req.fetch(path, { method, data: data === undefined && method !== "GET" && method !== "DELETE" ? {} : data, headers: { "X-Corvus-Request": "1", Accept: "application/json" } });
  if (!(okStatuses ?? [200, 201, 202, 204]).includes(res.status())) throw new Error(`${method} ${path}: ${res.status()} ${await res.text()}`);
  const text = await res.text();
  return (text ? JSON.parse(text) : null) as T;
}

/** The element that has keyboard focus, described for assertions. */
export async function focused(page: Page): Promise<{ tag: string; name: string; role: string | null; inDialog: boolean; visibleIndicator: boolean }> {
  return page.evaluate(() => {
    const el = document.activeElement as HTMLElement | null;
    if (!el || el === document.body) return { tag: "body", name: "", role: null, inDialog: false, visibleIndicator: false };
    const cs = getComputedStyle(el);
    // A focus indicator: an outline, a ring (box-shadow) or a changed border, on the element or the wrapper that draws it.
    const ind = (s: CSSStyleDeclaration) => (s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0) || (s.boxShadow !== "none" && s.boxShadow !== "");
    const wrap = el.closest<HTMLElement>(":focus-within:not(:focus)");
    return {
      tag: el.tagName.toLowerCase(),
      name: (el.getAttribute("aria-label") || el.textContent || (el as HTMLInputElement).placeholder || el.id || "").trim().slice(0, 80),
      role: el.getAttribute("role"),
      inDialog: !!el.closest('[role="dialog"], [role="alertdialog"], [role="menu"]'),
      visibleIndicator: ind(cs) || (!!wrap && ind(getComputedStyle(wrap))) || !!el.closest(".ck-card"),
    };
  });
}

/** Tabs through the page and returns what received focus, until focus leaves `limit` stops or wraps. */
export async function tabOrder(page: Page, limit = 60): Promise<Awaited<ReturnType<typeof focused>>[]> {
  const seen: Awaited<ReturnType<typeof focused>>[] = [];
  for (let i = 0; i < limit; i++) {
    await page.keyboard.press("Tab");
    seen.push(await focused(page));
  }
  return seen;
}

/** Opens a dialog with the keyboard from `trigger` and checks: focus moves inside, Tab stays
 *  inside (focus trap), Escape closes it and focus returns to the trigger. */
export async function checkDialogKeyboard(page: Page, trigger: Locator, o: { key?: "Enter" | "Space"; tabs?: number } = {}) {
  await trigger.focus();
  await page.keyboard.press(o.key ?? "Enter");
  const dialog = page.getByRole("dialog").last();
  await expect(dialog).toBeVisible();
  await expect.poll(async () => (await focused(page)).inDialog, { message: "focus moves into the dialog" }).toBe(true);
  for (let i = 0; i < (o.tabs ?? 25); i++) {
    await page.keyboard.press("Tab");
    const f = await focused(page);
    expect(f.inDialog, `Tab stays inside the dialog (stop ${i + 1}: <${f.tag}> ${f.name})`).toBe(true);
  }
  await page.keyboard.press("Shift+Tab");
  expect((await focused(page)).inDialog).toBe(true);
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(trigger, "focus returns to the control that opened the dialog").toBeFocused();
}

export async function gotoPage(page: Page, path: string, heading?: string | RegExp) {
  await page.goto(path);
  await expect(page.locator("main h1")).toBeVisible();
  if (heading) await expect(page.locator("main h1")).toHaveText(heading);
  // skeletons gone: the data of the page has loaded
  await expect(page.locator("main .skeleton")).toHaveCount(0);
}

/** The open slide-over / modal (the last one when a confirmation is stacked on a sheet). */
export const dialog = (page: Page) => page.getByRole("dialog").last();

/** Opens a sheet or modal from a button on the page. */
export async function openDialog(page: Page, button: string | RegExp, o: { exact?: boolean } = {}) {
  await page.getByRole("main").getByRole("button", { name: button, exact: o.exact ?? true }).first().click();
  await expect(dialog(page)).toBeVisible();
  return dialog(page);
}

/** Presses the dialog's primary button and waits until the dialog has closed (the save went through). */
export async function saveDialog(page: Page, button: string | RegExp = /^(Save & deploy|Save)$/) {
  const d = dialog(page);
  await d.getByRole("button", { name: button }).last().click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

/** Picks the option of a <select> whose text matches. */
export async function selectMatching(select: Locator, text: string | RegExp) {
  const value = await select.locator("option").filter({ hasText: text }).first().getAttribute("value");
  await select.selectOption(value ?? "");
}

/** A sonner toast with this text was shown (toasts are a polite live region). */
export async function expectToast(page: Page, text: string | RegExp) {
  await expect(page.locator("[data-sonner-toast]").filter({ hasText: text }).first()).toBeVisible();
}

/** Row of a table that contains the text. */
export const row = (page: Page, text: string | RegExp) => page.getByRole("main").getByRole("row").filter({ hasText: text }).first();

/** Opens the "Actions" menu of a row with the keyboard and picks an item with arrow keys + Enter. */
export async function rowAction(page: Page, rowText: string | RegExp, item: string | RegExp) {
  const trigger = row(page, rowText).getByRole("button", { name: "Actions" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  const target = menu.getByRole("menuitem", { name: item });
  await expect(target).toBeVisible();
  // Position of the focused item in the menu (-1: focus is not on an item).
  const items = menu.getByRole("menuitem");
  const at = () => items.evaluateAll((els) => els.indexOf(document.activeElement as Element));
  const want = await target.evaluate((el) => [...el.closest('[role="menu"]')!.querySelectorAll('[role="menuitem"]')].indexOf(el));
  // Opened from the keyboard, the menu puts focus on its first item.
  await expect.poll(at, { message: "focus moves into the menu" }).toBeGreaterThanOrEqual(0);
  // Radix moves focus for an arrow key in a timeout after the keydown: wait until it has moved
  // before looking again, or the next press lands after it and goes one item too far.
  for (let now = await at(); now < want; now = await at()) {
    await page.keyboard.press("ArrowDown");
    await expect.poll(at, { message: "menu items are reachable with the arrow keys" }).toBeGreaterThan(now);
  }
  await expect(target, "menu items are reachable with the arrow keys").toBeFocused();
  await page.keyboard.press("Enter");
  await expect(menu).toBeHidden();
}

/** Debug aid: CORVUS_E2E_SNAP=1 writes the accessibility tree of the page (or open dialog) to .tmp/snap. */
export async function snap(page: Page, name: string) {
  if (process.env.CORVUS_E2E_SNAP !== "1") return;
  mkdirSync(`${tmp}snap`, { recursive: true });
  const d = page.locator('[role="dialog"], [role="menu"]').last();
  const out = (await d.count()) ? await d.ariaSnapshot() : await page.locator("body").ariaSnapshot();
  writeFileSync(`${tmp}snap/${name.replace(/[^a-z0-9-]+/gi, "_")}.yaml`, out);
}
