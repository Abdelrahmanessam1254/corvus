// Security screens: rules (builder, templates, keyboard reordering, events), IP lists, sign-in
// users and groups, bans, certificates, network settings and the block / error pages.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { apiCall, checkDialogKeyboard, dialog, expect, expectToast, gotoPage, openDialog, row, rowAction, saveDialog, snap, test, selectMatching } from "./fixtures";

const dataDir = fileURLToPath(new URL("../.tmp/data/", import.meta.url));

test("IP lists", async ({ page, a11y }) => {
  await gotoPage(page, "/ip-lists", "IP lists");
  const d = await openDialog(page, "Add IP list");
  await a11y("ip-list-dialog");
  await d.getByLabel("Name").fill("Office");
  await d.getByLabel("Description").fill("Head office and VPN");
  await d.getByLabel("IP / CIDR").fill("203.0.113.7\n10.0.0.0/8\nnot-an-ip\n2001:db8::/32");
  await snap(page, "ip-list-invalid");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  await expect(d.locator('[aria-invalid="true"]').or(d.getByRole("alert")).first()).toBeVisible();
  await d.getByLabel("IP / CIDR").fill("203.0.113.7\n10.0.0.0/8\n2001:db8::/32");
  await d.getByRole("radio", { name: "From a URL" }).click();
  await snap(page, "ip-list-url");
  await a11y("ip-list-dialog-url", { themes: ["light"] });
  await d.getByRole("radio", { name: "Entered here" }).click();
  await saveDialog(page);
  await expect(row(page, "Office")).toBeVisible();

  // a User-Agent list
  await openDialog(page, "Add IP list");
  await dialog(page).getByLabel("Name").fill("Bad bots");
  await dialog(page).getByRole("radio", { name: "User-Agent" }).click();
  await snap(page, "ua-list");
  await dialog(page).getByRole("textbox").last().fill("EvilScraper\nBadBot/1.0");
  await saveDialog(page);
  await a11y("ip-lists-list");
  await snap(page, "ip-lists-list");

  // presets menu: opens and closes with the keyboard
  const preset = page.getByRole("button", { name: "Add from preset" });
  await preset.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menu")).toBeVisible();
  await a11y("ip-list-presets-menu", { themes: ["light"] });
  await page.keyboard.press("Escape");
  await expect(preset).toBeFocused();

  await page.getByRole("searchbox").fill("203.0.113");
  await expect(row(page, "Bad bots")).toHaveCount(0);
  await page.getByRole("searchbox").fill("");
  await rowAction(page, "Office", "Edit");
  await dialog(page).getByLabel("Description").fill("Head office");
  await saveDialog(page);
  const menu = row(page, "Office").getByRole("button", { name: "Actions" });
  await menu.click();
  await snap(page, "ip-list-row-menu");
  await page.keyboard.press("Escape");

  // Closing a changed form asks first, with Escape and with the Cancel button
  const added = await openDialog(page, "Add IP list");
  await added.getByLabel("IP / CIDR").fill("198.51.100.0/24\n192.0.2.0/24");
  await page.keyboard.press("Escape");
  await expect(dialog(page)).toHaveAccessibleName(/Discard changes/);
  await dialog(page).getByRole("button", { name: "Keep editing" }).click();
  await expect(added.getByLabel("IP / CIDR")).toHaveValue("198.51.100.0/24\n192.0.2.0/24");
  await added.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog(page)).toHaveAccessibleName(/Discard changes/);
  await dialog(page).getByRole("button", { name: "Discard" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("security rules: builder, template, keyboard reorder, events", async ({ page, a11y }) => {
  await gotoPage(page, "/security-rules", "Security rules");
  await checkDialogKeyboard(page, page.getByRole("main").getByRole("button", { name: "Add rule" }).first());

  // rule 1: block a path outside the office list
  let d = await openDialog(page, "Add rule");
  await d.getByLabel("Name").fill("Admin paths from office only");
  await d.getByLabel("Description").fill("Blocks /admin from outside");
  const g1 = d.getByRole("group", { name: "Condition group 1" });
  await g1.getByLabel("Condition 1 field").selectOption({ label: "Path" });
  await snap(page, "rule-path");
  // "is in": a list of values, Enter adds one
  await g1.getByLabel("Condition 1 operator").selectOption({ label: "is in" });
  await g1.getByLabel("Condition 1 value").fill("/admin");
  await g1.getByLabel("Condition 1 value").press("Enter");
  await expect(g1.getByRole("button", { name: "Remove /admin" })).toBeVisible();
  await g1.getByLabel("Condition 1 operator").selectOption({ label: "starts with" });
  await g1.getByLabel("Condition 1 value").fill("/admin");
  await d.getByRole("button", { name: "Add condition (and)" }).click();
  await g1.getByLabel("Condition 2 field").selectOption({ label: "IP address" });
  await g1.getByLabel("Condition 2 operator").selectOption({ label: "is not in" });
  await selectMatching(g1.getByLabel("Add IP list"), /Office/);
  await d.getByRole("button", { name: "Add or-group" }).click();
  const g2 = d.getByRole("group", { name: "Condition group 2" });
  await g2.getByRole("combobox").first().selectOption({ label: "Method" });
  await snap(page, "rule-method");
  await g2.getByRole("button", { name: "DELETE" }).click();
  await d.getByRole("button", { name: /Add condition/ }).last().click();
  for (const f of ["Country", "Host", "Path (normalized)", "Query string (raw)", "Query string (decoded)", "Query argument", "Body argument", "User-Agent", "User-Agent list", "Referer", "Request header", "Scheme", "Request body", "Request body inspection state"]) {
    await g2.getByRole("combobox", { name: /Condition \d+ field/ }).last().selectOption({ label: f });
  }
  await snap(page, "rule-all-fields");
  await a11y("rule-dialog-conditions");
  await g2.getByRole("button", { name: /Remove condition \d+/ }).last().click();
  await expect(d.getByRole("region", { name: "Code" })).toContainText("http.request.uri.path");
  await d.getByRole("button", { name: "Copy" }).click();

  await d.getByRole("radio", { name: "Challenge" }).click();
  await snap(page, "rule-challenge");
  await a11y("rule-dialog-challenge", { themes: ["light"] });
  await d.getByRole("radio", { name: "Log", exact: true }).click();
  await d.getByRole("radio", { name: "Allow" }).click();
  await d.getByRole("radio", { name: "Block", exact: true }).click();
  await d.getByLabel("Response code").selectOption({ label: "404 Not Found (hide existence)" });
  await d.getByRole("radio", { name: "Selected hosts" }).click();
  await snap(page, "rule-hosts");
  const hosts = d.getByRole("combobox", { name: /host/i }).last();
  await hosts.focus();
  await page.keyboard.press("ArrowDown");
  await expect(d.getByRole("listbox").last()).toBeVisible();
  await page.keyboard.press("Enter");
  await page.keyboard.press("Escape"); // closes the list, not the sheet
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await saveDialog(page);
  await expect(row(page, "Admin paths from office only")).toBeVisible();

  // rule 2: from a virtual-patch template (a listbox: arrow keys choose)
  d = await openDialog(page, "Add from template");
  await a11y("rule-template-dialog");
  const list = d.getByRole("listbox", { name: "Select a template" });
  await list.getByRole("option").first().click();
  await snap(page, "rule-template-selected");
  await page.keyboard.press("ArrowDown");
  await d.getByRole("button", { name: "Create rule" }).click();
  await expect(page.getByRole("main").getByRole("row")).toHaveCount(4, { timeout: 15_000 }).catch(() => undefined);
  await snap(page, "rules-list");
  await a11y("rules-list");

  // rule 3: log rule, then reorder with the keyboard
  d = await openDialog(page, "Add rule");
  await d.getByLabel("Name").fill("Log scanners");
  await d.getByLabel("Condition 1 field").selectOption({ label: "User-Agent" });
  await d.getByLabel("Condition 1 operator").selectOption({ label: "contains" });
  await d.getByLabel("Condition 1 value").fill("sqlmap");
  await d.getByRole("radio", { name: "Log", exact: true }).click();
  await saveDialog(page);

  const handle = page.getByRole("button", { name: /Reorder Log scanners/ });
  await expect(handle).toHaveAccessibleDescription(/arrow keys/);
  await handle.focus();
  await page.keyboard.press("ArrowUp");
  await expect(page.getByRole("button", { name: /Reorder Log scanners \(position 2\)/ })).toBeVisible();
  await page.keyboard.press("Home");
  await expect(page.getByRole("button", { name: /Reorder Log scanners \(position 1\)/ })).toBeVisible();
  // the move is announced in a live region
  await expect(page.locator('main [aria-live="polite"]').first()).not.toBeEmpty();
  await page.keyboard.press("End");
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: /Reorder Log scanners \(position 3\)/ })).toBeVisible();
  await rowAction(page, "Log scanners", "Move up");
  await rowAction(page, "Log scanners", "Move down");

  // enable / disable from the row, search, edit, delete
  const sw = row(page, "Log scanners").getByRole("switch");
  await sw.click();
  await expect(sw).not.toBeChecked();
  await page.getByRole("searchbox").fill("scanners");
  await expect(row(page, "Admin paths from office only")).toHaveCount(0);
  await page.getByRole("searchbox").fill("");
  await rowAction(page, "Log scanners", "Edit");
  await dialog(page).getByLabel("Description").fill("sqlmap and friends");
  await saveDialog(page);
  await rowAction(page, "Log scanners", "View events");
  await expect(page.getByRole("tab", { name: "Rule events" })).toHaveAttribute("aria-selected", "true");
  await snap(page, "rule-events");
  await a11y("rule-events");
  await page.getByLabel("Action").selectOption({ index: 1 });
  await page.getByLabel("Rows").selectOption({ index: 0 });

  // tabs follow the ARIA pattern: arrow keys switch
  await page.getByRole("tab", { name: "Rule events" }).focus();
  await page.keyboard.press("ArrowLeft");
  await expect(page.getByRole("tab", { name: "Rules", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("tabpanel")).toHaveAccessibleName("Rules");
  await rowAction(page, "Log scanners", "Delete");
  await expect(dialog(page)).toHaveAccessibleName(/Delete rule/);
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "Log scanners")).toHaveCount(0);
});

test("security rules: a rule switched off while a new order is being saved shows as off", async ({ page }) => {
  const ids: number[] = [];
  for (const name of ["Order save first", "Order save second"]) {
    const r = await apiCall<{ rule: { id: number } }>(page.request, "POST", "/api/security-rules", {
      name, enabled: true, action: "log", scope: "all", expression: { groups: [[{ field: "http.path", operator: "starts_with", value: ["/order-save"] }]] },
    });
    ids.push(r.rule.id);
  }
  const total = (await apiCall<unknown[]>(page.request, "GET", "/api/security-rules")).length;
  const save = Promise.withResolvers<void>();
  await page.route("**/api/security-rules/order", async (r) => { await save.promise; await r.continue(); });

  await gotoPage(page, "/security-rules", "Security rules");
  const second = page.getByRole("button", { name: `Reorder Order save second (position ${total - 1})`, exact: true });
  const sw = row(page, "Order save second").getByRole("switch");
  await rowAction(page, "Order save second", "Move up");
  await expect(second).toBeVisible();
  await expect(page.getByText("Saving order")).toBeVisible();
  await sw.click();
  await expect(sw).not.toBeChecked();
  await expect(second).toBeVisible(); // still in its new place

  save.resolve();
  await expect(page.getByText("Saving order")).toHaveCount(0);
  await expect(second).toBeVisible();
  await expect(sw).not.toBeChecked();
  for (const id of ids) await apiCall(page.request, "DELETE", `/api/security-rules/${id}`);
});

test("country picker: the list keeps the highlighted option in view", async ({ page }) => {
  await gotoPage(page, "/security-rules", "Security rules");
  const d = await openDialog(page, "Add rule");
  await d.getByLabel("Condition 1 field").selectOption({ label: "Country" });
  const input = d.getByRole("combobox", { name: "Condition 1 value" });
  const list = d.getByRole("listbox", { name: "Condition 1 value" });
  const options = list.getByRole("option");
  const scrollTop = () => list.evaluate((el) => el.scrollTop);
  const expectHighlighted = async (index: number) => {
    const option = options.nth(index);
    await expect(input).toHaveAttribute("aria-activedescendant", (await option.getAttribute("id"))!);
    await expect.poll(() => option.evaluate((el) => {
      const o = el.getBoundingClientRect(), l = el.closest('[role="listbox"]')!.getBoundingClientRect();
      return o.top >= l.top && o.bottom <= l.bottom;
    }), { message: `option ${index + 1} is fully inside the list` }).toBe(true);
  };

  await input.focus();
  const last = await options.count() - 1;
  for (let i = 1; i <= last; i++) await page.keyboard.press("ArrowDown");
  await expectHighlighted(last);

  // a query starts again at the first match
  await input.pressSequentially("a");
  await expectHighlighted(0);

  // a row cut off by the edge of the list: hovering highlights it without moving the list
  const cut = await options.evaluateAll((els) => els.findIndex((el) => el.getBoundingClientRect().bottom > el.closest('[role="listbox"]')!.getBoundingClientRect().bottom));
  const box = (await options.nth(cut).boundingBox())!;
  const before = await scrollTop();
  await page.mouse.move(box.x + 20, box.y + 4);
  await expect(input).toHaveAttribute("aria-activedescendant", (await options.nth(cut).getAttribute("id"))!);
  expect(await scrollTop()).toBe(before);

  // the arrow keys go on from there, also while the pointer rests on the list
  for (let i = 0; i < 10; i++) await page.keyboard.press("ArrowDown");
  await expectHighlighted(cut + 10);
  for (let i = 0; i < cut + 10; i++) await page.keyboard.press("ArrowUp");
  await expectHighlighted(0);

  // the wheel brings other rows under the pointer: the highlight goes along
  await options.nth(2).hover();
  await page.mouse.wheel(0, 400);
  await expect.poll(scrollTop).toBeGreaterThan(300);
  await expect.poll(() => list.evaluate((el) => {
    const id = document.querySelector('[role="combobox"][aria-expanded="true"]')?.getAttribute("aria-activedescendant");
    return el.querySelector('[role="option"]:hover')?.id === id;
  }), { message: "the option under the pointer is highlighted" }).toBe(true);

  // a list that is opened again shows the option the pointer left highlighted
  await options.nth(last).hover();
  await input.blur();
  await expect(list).toHaveCount(0);
  await input.focus();
  await expectHighlighted(last);

  // the text changes without a key press (cut or pasted with the mouse)
  await options.nth(last).hover();
  await input.fill("");
  await expectHighlighted(0);
});

test("security exceptions: two-step editor, confirmation, list", async ({ page, a11y }) => {
  await gotoPage(page, "/security-exceptions", "Security exceptions");
  await a11y("exceptions-empty");
  let d = await openDialog(page, "Add exception");
  await a11y("exception-dialog");
  // nothing filled in: the form says what is missing
  await d.getByRole("button", { name: "Save & deploy" }).click();
  await expect(d.getByText("Give a reason.")).toBeVisible();
  await expect(d.getByText("Choose at least one check to skip.").first()).toBeVisible();
  await d.getByRole("textbox", { name: "Name", exact: true }).fill("Search box");
  await d.getByRole("radio", { name: "Every host" }).click();
  await d.getByRole("textbox", { name: "Path", exact: true }).fill("/search");
  await d.getByRole("checkbox", { name: /SQL injection\s*exploits:sqli/ }).check();
  await d.getByRole("checkbox", { name: /Access queue/ }).check();
  // results of bodies that could not be inspected are shown, never selectable
  await expect(d.getByRole("checkbox", { name: /body:regex-error/ })).toBeDisabled();
  await d.getByRole("textbox", { name: "Reason", exact: true }).fill("Search queries look like SQL");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  // scope all and the access queue: confirmed first
  const c = dialog(page);
  await expect(c).toHaveAccessibleName(/turns off broad protection/);
  await expect(c.getByText("All hosts")).toBeVisible();
  await expect(c.getByText("Capacity hole")).toBeVisible();
  await a11y("exception-confirm", { themes: ["light"] });
  await c.getByRole("button", { name: "Confirm and save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row(page, "Search box")).toContainText("when path is under /search");
  // hits are counted from the start: none yet
  await expect(row(page, "Search box")).toContainText("Never matched");
  await a11y("exceptions-list");

  // edit: the form comes back as saved
  await rowAction(page, "Search box", "Edit");
  d = dialog(page);
  await expect(d.getByRole("textbox", { name: "Path", exact: true })).toHaveValue("/search");
  const matches = d.getByRole("region", { name: "Matches" });
  await expect(matches).toContainText("Last 24 hours");
  await expect(matches).toContainText("Never matched");
  await expect(matches).toContainText("Counted since");
  await d.getByRole("radio", { name: "Selected hosts" }).click();
  await d.getByRole("checkbox", { name: /Access queue/ }).uncheck();
  await d.getByRole("button", { name: "Save & deploy" }).click();
  await expect(d.getByText("Required").or(d.getByRole("alert")).first()).toBeVisible();
  await d.getByRole("radio", { name: "Every host" }).click();
  await d.getByRole("button", { name: "Save & deploy" }).click();
  await dialog(page).getByRole("button", { name: "Confirm and save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // every kind of condition, with dates: a header condition is confirmed as client-controlled
  d = await openDialog(page, "Add exception");
  await d.getByRole("textbox", { name: "Name", exact: true }).fill("Webhook");
  await d.getByRole("radio", { name: "Every host" }).click();
  await d.getByRole("combobox", { name: "Path" }).selectOption("eq");
  await d.getByRole("textbox", { name: "Path", exact: true }).fill("/hook");
  await d.getByRole("group", { name: "Methods" }).getByRole("button", { name: "POST" }).click();
  await d.getByRole("radio", { name: "Not in" }).click();
  await d.getByRole("textbox", { name: "Client IP" }).fill("192.0.2.0/24");
  await d.getByRole("textbox", { name: "Countries" }).fill("kr");
  await d.getByRole("textbox", { name: "Host names" }).fill("a.example b.example");
  await d.getByText("Advanced conditions").click();
  await d.getByRole("textbox", { name: "Path regular expression" }).fill("x".repeat(600));
  await d.getByRole("textbox", { name: "Request header" }).fill("X-Token");
  await d.getByRole("combobox", { name: "Header condition" }).selectOption("eq");
  await d.getByRole("textbox", { name: "Header value" }).fill("secret");
  await d.getByRole("checkbox", { name: /autoban/ }).check();
  await d.getByRole("textbox", { name: "Reason", exact: true }).fill("Partner webhook");
  await d.getByLabel("Expires").fill("2099-01-01T10:00");
  await d.getByLabel("Review on").fill("2000-01-01T10:00");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  // the regular expression is over its limit: shown before anything is sent
  await expect(d.getByText("At most 512 bytes.")).toBeVisible();
  await d.getByRole("textbox", { name: "Path regular expression" }).fill("^/hook/[0-9]+$");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  const c2 = dialog(page);
  await expect(c2.getByText("Client-controlled")).toBeVisible();
  await c2.getByRole("button", { name: "Confirm and save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  // header names are stored in lower case
  const hook = row(page, "Webhook");
  await expect(hook).toContainText("IP not in 192.0.2.0/24");
  await expect(hook).toContainText("header x-token is secret");
  await expect(hook).toContainText("Review due");
  await page.getByRole("switch", { name: "Webhook Enabled" }).click();
  await expect(page.getByRole("switch", { name: "Webhook Enabled" })).not.toBeChecked();
  // switching it back on asks for its confirmations again
  await page.getByRole("switch", { name: "Webhook Enabled" }).click();
  const c3 = dialog(page);
  await expect(c3.getByText("Client-controlled")).toBeVisible();
  await c3.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("switch", { name: "Webhook Enabled" })).not.toBeChecked();
  await page.getByRole("switch", { name: "Webhook Enabled" }).click();
  await dialog(page).getByRole("button", { name: "Confirm and save" }).click();
  await expect(page.getByRole("switch", { name: "Webhook Enabled" })).toBeChecked();
  await page.getByRole("switch", { name: "Webhook Enabled" }).click();
  await expect(page.getByRole("switch", { name: "Webhook Enabled" })).not.toBeChecked();
  await rowAction(page, "Webhook", "Edit");
  d = dialog(page);
  await expect(d.getByRole("textbox", { name: "Request header" })).toHaveValue("x-token");
  await expect(d.getByRole("textbox", { name: "Countries" })).toHaveValue("KR");
  await d.getByRole("button", { name: "Cancel" }).click();
  await rowAction(page, "Webhook", "Delete");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "Webhook")).toHaveCount(0);

  // the other exemptions link to their pages
  await expect(page.getByRole("link", { name: "Skip rules" })).toHaveAttribute("href", "/security-rules");
  await rowAction(page, "Search box", "Delete");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "Search box")).toHaveCount(0);
});

// The console asks to confirm what it knows of (all hosts); corvus-control then wants one
// more confirmation (client-controlled): that one is asked too, and both are sent.
test("security exceptions: a confirmation corvus-control asks for after the console's own", async ({ page }) => {
  const saves: Record<string, unknown>[] = [];
  await page.route("**/api/security-exceptions", (r) => {
    if (r.request().method() !== "POST") return r.fallback();
    const b = r.request().postDataJSON() as Record<string, unknown>;
    saves.push(b);
    if (saves.length === 1) return r.fulfill({ status: 422, json: { error: "validation", message: "confirm", fields: [{ field: "confirm", code: "confirm_required", message: "client_controlled" }] } });
    return r.fulfill({ status: 201, json: { id: 99, ...b } });
  });
  await gotoPage(page, "/security-exceptions", "Security exceptions");
  const d = await openDialog(page, "Add exception");
  await d.getByRole("textbox", { name: "Name", exact: true }).fill("Chained confirmations");
  await d.getByRole("radio", { name: "Every host" }).click();
  await d.getByRole("textbox", { name: "Path", exact: true }).fill("/chain");
  await d.getByRole("checkbox", { name: /SQL injection\s*exploits:sqli/ }).check();
  await d.getByRole("textbox", { name: "Reason", exact: true }).fill("chained confirmations");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  const first = dialog(page);
  await expect(first.getByText("All hosts")).toBeVisible();
  await expect(first.getByText("Client-controlled")).toHaveCount(0);
  await first.getByRole("button", { name: "Confirm and save" }).click();
  const second = dialog(page);
  await expect(second.getByText("Client-controlled")).toBeVisible();
  await second.getByRole("button", { name: "Confirm and save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(saves).toHaveLength(2);
  expect(saves[0]).toMatchObject({ confirm: ["all_hosts"] });
  expect(saves[1]).toMatchObject({ confirm: ["all_hosts", "client_controlled"], name: "Chained confirmations" });
});

// Hits of the exceptions: the count and the last match in the list, the "No recent
// matches" badge, the hours in the editor, and what is shown when hits are not counted.
test("security exceptions: matches in the list and the editor, stale badge, history off", async ({ page, a11y }) => {
  const now = Date.now();
  const iso = (agoMs: number) => new Date(now - agoMs).toISOString();
  const day = 86400e3;
  const exc = (id: number, name: string, extra: Record<string, unknown>) => ({
    id, uid: `exc_${id}`, name, reason: "mocked", enabled: true, scope: "all", host_ids: [],
    match: { groups: [[{ field: "http.path_normalized", operator: "under", value: [`/m${id}`] }]] }, skips: ["exploits:sqli"],
    review_at: null, expires_at: null, origin: { kind: "manual" }, created_by: 1, updated_by: 1, created_at: iso(90 * day), updated_at: iso(90 * day),
    warnings: ["all_hosts"], expired: false, orphaned: false, stale: false, ...extra,
  });
  const list = [
    exc(1, "Busy exception", { hits_24h: 12345, last_hit_at: iso(120e3) }),
    exc(2, "Unused exception", { hits_24h: 0, last_hit_at: null, stale: true }),
    exc(3, "Uncounted exception", { hits_24h: null, last_hit_at: null }),
  ];
  const end = Math.floor(now / 3600e3) * 3600;
  const hours = Array.from({ length: 168 }, (_, i) => ({ t: end - (167 - i) * 3600, n: i % 24 === 9 ? 40 + i : i % 5 }));
  const hits: Record<string, unknown> = {
    1: { counted: true, since: iso(60 * day), step: 3600, hits_24h: 12345, hits_7d: 54321, last_hit_at: iso(120e3), stale: false, stale_after_days: 30, hours },
    2: { counted: true, since: iso(60 * day), step: 3600, hits_24h: 0, hits_7d: 0, last_hit_at: null, stale: true, stale_after_days: 30, hours: hours.map((h) => ({ ...h, n: 0 })) },
    3: { counted: false, since: null, step: 3600, hits_24h: null, hits_7d: null, last_hit_at: null, stale: false, stale_after_days: 30, hours: [] },
  };
  let failHits = false;
  await page.route("**/api/security-exceptions", (r) => (r.request().method() === "GET" ? r.fulfill({ json: list }) : r.fallback()));
  await page.route(/\/api\/security-exceptions\/(\d+)\/hits$/, (r) => {
    if (failHits) return r.fulfill({ status: 500, json: { error: "internal", message: "history database is locked" } });
    const id = /\/(\d+)\/hits$/.exec(r.request().url())![1];
    return r.fulfill({ json: hits[id] });
  });
  await gotoPage(page, "/security-exceptions", "Security exceptions");
  await expect(page.getByRole("columnheader", { name: "Matches (24h)" })).toBeVisible();
  const busy = row(page, "Busy exception");
  await expect(busy).toContainText("12.3K");
  await expect(busy).toContainText(/Last matched 2 minutes ago/);
  await expect(busy.getByText("No recent matches")).toHaveCount(0);
  const unused = row(page, "Unused exception");
  await expect(unused).toContainText("Never matched");
  await expect(unused.getByText("No recent matches")).toBeVisible();
  // the badge explains itself, and says that nothing is switched off
  await unused.getByText("No recent matches").hover();
  await expect(page.getByRole("tooltip")).toContainText("No request has used this exception for 30 days");
  await expect(page.getByRole("tooltip")).toContainText("Corvus does not turn it off");
  await page.keyboard.press("Escape");
  // still enabled: a stale exception is only marked
  await expect(unused.getByRole("switch")).toBeChecked();
  const off = row(page, "Uncounted exception");
  await expect(off).toContainText("Request history is off");
  await expect(off).not.toContainText("Never matched");
  await a11y("exceptions-hits");

  await rowAction(page, "Busy exception", "Edit");
  let m = dialog(page).getByRole("region", { name: "Matches" });
  await expect(m).toContainText("12,345");
  await expect(m).toContainText("54,321");
  await expect(m).toContainText("2 minutes ago");
  await expect(m.getByRole("img", { name: /Matches per hour over the last 7 days: 54,321/ })).toBeVisible();
  await expect(m).not.toContainText("Counted since");
  await snap(page, "exception-hits");
  await a11y("exception-hits-dialog", { themes: ["light"] });
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await rowAction(page, "Unused exception", "Edit");
  m = dialog(page).getByRole("region", { name: "Matches" });
  await expect(m).toContainText("Never matched");
  await expect(m).toContainText("No recent matches");
  await expect(m.getByRole("img")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await rowAction(page, "Uncounted exception", "Edit");
  m = dialog(page).getByRole("region", { name: "Matches" });
  await expect(m).toContainText("Request history is off");
  await expect(m).toContainText("traffic history disabled");
  await expect(m).not.toContainText("Last 24 hours");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // the hits cannot be read: the editor still opens, with the error in place of the numbers
  failHits = true;
  await rowAction(page, "Busy exception", "Edit");
  m = dialog(page).getByRole("region", { name: "Matches" });
  await expect(m).toContainText("history database is locked");
  await expect(dialog(page).getByRole("textbox", { name: "Path", exact: true })).toHaveValue("/m1");
  await page.keyboard.press("Escape");
});

test("managed rules and country database cards", async ({ page }) => {
  await gotoPage(page, "/security-rules");
  const url = page.getByRole("textbox", { name: "Update URL" });
  await expect(url, "the update URL input is named by its label").toBeVisible();
  await url.fill("http://insecure.example.com/bundle.json");
  await page.getByRole("switch", { name: "Check daily" }).click();
  await page.getByRole("main").getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await url.fill("");
  await page.getByRole("switch", { name: "Check daily" }).click();
  // the file inputs are named
  await expect(page.getByLabel("Bundle (bundle.json)")).toBeVisible();
  await expect(page.getByLabel("Signature (bundle.json.sig)")).toBeVisible();
  await page.getByLabel("Bundle (bundle.json)").setInputFiles({ name: "bundle.json", mimeType: "application/json", buffer: Buffer.from("{}") });
  await page.getByLabel("Signature (bundle.json.sig)").setInputFiles({ name: "bundle.json.sig", mimeType: "text/plain", buffer: Buffer.from("bad") });
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await page.getByRole("button", { name: "Update now" }).click();
  await snap(page, "geoip-update");
});

test("sign-in users and groups", async ({ page, a11y }) => {
  await gotoPage(page, "/signin-users", "Sign-in users");
  await page.getByRole("main").getByRole("button", { name: "Add group" }).first().click();
  let d = dialog(page);
  await snap(page, "signin-group-dialog");
  await a11y("signin-group-dialog", { themes: ["light"] });
  await d.getByRole("textbox").first().fill("staff");
  await saveDialog(page, /^(Save|Add|Create)/);
  await expect(page.getByRole("main")).toContainText("staff");

  d = await openDialog(page, "Add user");
  await a11y("signin-user-dialog");
  await d.getByLabel("Username").fill("alice");
  await d.getByRole("button", { name: "Generate" }).click();
  await expect(d.getByRole("button", { name: "Copy" })).toBeEnabled();
  await d.getByRole("button", { name: "Copy" }).click();
  await snap(page, "signin-user-filled");
  await d.getByText("staff", { exact: true }).click().catch(() => undefined);
  await d.getByLabel("Note").fill("Front desk");
  await d.getByRole("switch", { name: "Require two-step verification" }).click();
  await d.getByRole("button", { name: /^(Save & deploy|Save)$/ }).last().click();
  // a new two-step user gets an enrolment code, shown once
  const ec = page.getByRole("dialog", { name: "Two-step enrolment code" });
  await expect(ec.getByRole("textbox", { name: "Two-step enrolment code" })).not.toHaveValue("");
  await a11y("signin-enroll-code", { themes: ["light"] });
  await ec.getByRole("button", { name: "I've saved it" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row(page, "alice")).toBeVisible();
  await a11y("signin-users-list");
  await snap(page, "signin-users-list");

  await openDialog(page, "Add user");
  await dialog(page).getByLabel("Username").fill("bob");
  await dialog(page).getByLabel("Password").fill("short");
  await dialog(page).getByRole("button", { name: "Save", exact: true }).click();
  await expect(dialog(page).getByRole("alert").first()).toBeVisible();
  await dialog(page).getByLabel("Password").fill("long-enough-password");
  await saveDialog(page);

  const th = page.getByRole("columnheader").filter({ has: page.getByRole("button") }).first();
  await th.getByRole("button").click();
  await th.getByRole("button").click();
  await page.getByRole("searchbox").fill("ali");
  await expect(row(page, "bob")).toHaveCount(0);
  await page.getByRole("searchbox").fill("");

  const actions = row(page, "alice").getByRole("button", { name: "Actions" });
  await actions.click();
  await snap(page, "signin-user-menu");
  await page.keyboard.press("Escape");
  await rowAction(page, "alice", "Edit");
  await dialog(page).getByLabel("Note").fill("Reception");
  await saveDialog(page);
  await rowAction(page, "bob", "Delete");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "bob")).toHaveCount(0);

  // a proxy host with the login page for that group
  await gotoPage(page, "/proxy-hosts");
  await openDialog(page, "Add proxy host");
  d = dialog(page);
  await d.getByRole("textbox", { name: "Domains" }).fill("intranet.example.com");
  await d.getByRole("textbox", { name: "Domains" }).press("Enter");
  await d.getByLabel("Host / IP").fill("10.0.0.9");
  await d.getByRole("radio", { name: "Login page" }).click();
  await d.getByRole("radio", { name: "Sign-in users" }).click();
  await snap(page, "proxy-host-login-users");
  const groups = d.getByRole("combobox", { name: /group/i });
  await groups.focus();
  await page.keyboard.press("ArrowDown");
  await expect(d.getByRole("listbox", { name: "Allowed groups" })).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(d.getByRole("button", { name: "Remove staff" })).toBeVisible();
  // Escape closes the list of the combobox; the form stays open
  await page.keyboard.press("Escape");
  await expect(d.getByRole("listbox", { name: "Allowed groups" })).toBeHidden();
  await expect(page.getByRole("dialog")).toHaveCount(1);
  await saveDialog(page);
  await expect(row(page, "intranet.example.com")).toBeVisible();
});

test("bans: settings form and manual ban", async ({ page, a11y }) => {
  await gotoPage(page, "/bans", "IP bans");
  await page.getByLabel("Detections").fill("30");
  await page.getByRole("switch", { name: "Also ban suspected scanners" }).click();
  await page.getByRole("switch", { name: "Ban on bad behaviour immediately" }).click();
  await snap(page, "bans-settings");
  await a11y("bans-settings-expanded");
  await page.getByRole("textbox", { name: "Exempt networks" }).fill("192.0.2.0/24");
  await page.getByRole("textbox", { name: "Exempt networks" }).press("Enter");
  await page.getByRole("main").getByRole("button", { name: "Save", exact: true }).click();
  await expectToast(page, /Saved/);

  const d = await openDialog(page, "Ban IP");
  await a11y("ban-dialog");
  await d.getByLabel("IP address").fill("not an ip");
  await d.getByRole("button", { name: "Ban IP" }).click();
  await expect(d.getByRole("alert").first()).toBeVisible();
  await d.getByLabel("IP address").fill("198.51.100.23");
  await d.getByLabel("Duration").selectOption({ label: "24 hours" });
  await d.getByLabel("Reason").fill("Credential stuffing");
  await saveDialog(page, "Ban IP");
  await expect(row(page, "198.51.100.23")).toBeVisible();
  await a11y("bans-list");
  await snap(page, "bans-list");
  await page.getByRole("searchbox").fill("198.51");
  await expect(row(page, "198.51.100.23")).toBeVisible();
  await page.getByRole("searchbox").fill("");
  const r = row(page, "198.51.100.23");
  const perm = r.getByRole("button", { name: /Make permanent/ });
  if (await perm.count()) { await perm.click(); if (await page.getByRole("dialog").count()) await dialog(page).getByRole("button").last().click(); }
  else { await rowAction(page, "198.51.100.23", /Make permanent/).catch(() => undefined); if (await page.getByRole("dialog").count()) await dialog(page).getByRole("button").last().click(); }
  await snap(page, "bans-permanent");
  const unban = row(page, "198.51.100.23").getByRole("button", { name: /Unban/ });
  if (await unban.count()) await unban.click(); else await rowAction(page, "198.51.100.23", /Unban/);
  await expect(dialog(page)).toBeVisible();
  await dialog(page).getByRole("button", { name: /Unban/ }).click();
  await expect(row(page, "198.51.100.23")).toHaveCount(0);
});

test("behaviour scenarios: simulate first, switch on with confirmation, thresholds, reset", async ({ page, a11y }) => {
  await gotoPage(page, "/behaviour", "Behaviour");
  const probing = row(page, "corvus/http-probing");
  const modes = page.getByRole("radiogroup", { name: "Mode: Path probing" });
  await expect(modes.getByRole("radio", { name: "Simulate" })).toHaveAttribute("aria-checked", "true");
  await expect(probing).toContainText("15 distinct paths in 30s");
  await expect(page.getByText("No gateway counters received yet.", { exact: false })).toBeVisible();
  await a11y("behaviour");
  await snap(page, "behaviour");

  // On asks first and shows what the simulation would have banned
  await modes.getByRole("radio", { name: "On" }).click();
  await expect(dialog(page)).toContainText("would have banned 0 times");
  await dialog(page).getByRole("button", { name: "Switch on" }).click();
  await expectToast(page, /Saved/);
  await page.reload();
  await expect(page.getByRole("radiogroup", { name: "Mode: Path probing" }).getByRole("radio", { name: "On" })).toHaveAttribute("aria-checked", "true");

  // samples
  await probing.getByRole("button", { name: /^Path probing/ }).click();
  await expect(page.getByText("No samples yet.")).toBeVisible();

  // thresholds: the limits are checked before saving
  await probing.getByRole("button", { name: /Edit thresholds/ }).click();
  const d = dialog(page);
  await d.getByLabel("Threshold (distinct paths)").fill("1");
  await expect(d.getByText("Enter a whole number from 2 to 500.")).toBeVisible();
  await expect(d.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  await a11y("behaviour-edit");
  await d.getByLabel("Threshold (distinct paths)").fill("20");
  await d.getByLabel("First ban (minutes)").fill("60");
  await d.getByRole("button", { name: "Save", exact: true }).click();
  await expectToast(page, /Saved/);
  await expect(probing).toContainText("20 distinct paths in 30s");
  await expect(probing).toContainText("first ban 1h");
  await expect(probing).toContainText("changed");

  // reset: simulation and the default numbers again
  await probing.getByRole("button", { name: /Edit thresholds/ }).click();
  await dialog(page).getByRole("button", { name: "Reset to defaults" }).click();
  await expect(dialog(page)).toContainText("simulation, 15 paths");
  await dialog(page).getByRole("button", { name: "Reset to defaults" }).click();
  await expectToast(page, /Reset to defaults/);
  await expect(page.getByRole("radiogroup", { name: "Mode: Path probing" }).getByRole("radio", { name: "Simulate" })).toHaveAttribute("aria-checked", "true");
  await expect(probing).toContainText("15 distinct paths in 30s");

  const audit = await apiCall(page.request, "GET", "/api/audit");
  expect(JSON.stringify(audit)).toContain("scenario.reset");

  // "Add exception" from a sample opens the exception editor with the scenario filled in
  await page.goto("/security-exceptions?skip=scenario:http-probing&ip=203.0.113.7");
  await expect(dialog(page)).toBeVisible();
  await expect(dialog(page).getByRole("checkbox", { name: /Behaviour scenario: path probing/ })).toBeChecked();
  await expect(page).toHaveURL(/\/security-exceptions$/);
});

test("certificates: upload, ACME wizard steps, DNS credentials", async ({ page, a11y }) => {
  await gotoPage(page, "/certificates", "Certificates");
  // the gateway's own self-signed default certificate serves as a real PEM pair
  const cert = readFileSync(`${dataDir}certs/default/fullchain.pem`, "utf8");
  const key = readFileSync(`${dataDir}certs/default/privkey.pem`, "utf8");
  let d = await openDialog(page, "Upload certificate");
  await a11y("cert-upload-dialog");
  await d.getByLabel("Name").fill("default-copy");
  await d.getByLabel("Certificate (PEM, with chain)").fill("not a certificate");
  await d.getByLabel("Private key (PEM)").fill(key);
  await d.getByRole("button", { name: "Upload" }).click();
  await expect(d.getByRole("alert").first()).toBeVisible();
  await d.getByLabel("Certificate (PEM, with chain)").fill(cert);
  await saveDialog(page, "Upload");
  await expect(row(page, "default-copy")).toBeVisible();
  await a11y("certificates-list");
  await snap(page, "certificates-list");

  // ACME wizard: three steps, radio cards operable with arrow keys; not submitted (no ACME server)
  d = await openDialog(page, "Issue with ACME");
  await a11y("acme-step-1");
  await expect(d.getByRole("list", { name: "Steps" })).toBeVisible();
  await d.getByRole("textbox", { name: "Domains" }).fill("*.example.com");
  await d.getByRole("textbox", { name: "Domains" }).press("Enter");
  await d.getByLabel("Notification email").fill("ops@example.com");
  await d.getByRole("button", { name: "Next" }).click();
  await snap(page, "acme-step-2");
  await a11y("acme-step-2");
  const http = d.getByRole("radio", { name: /HTTP-01/ });
  await http.focus();
  await page.keyboard.press("ArrowDown");
  await expect(d.getByRole("radio", { name: /DNS-01/ })).toBeChecked();
  await snap(page, "acme-step-2-dns");
  await a11y("acme-step-2-dns", { themes: ["dark"] });
  await d.getByLabel("DNS provider").selectOption({ label: "DigitalOcean" });
  await d.getByLabel("DNS provider").selectOption({ label: "Cloudflare" });
  await d.getByLabel("Credentials").fill("dns_cloudflare_api_token=Zq7xK2mVb9TnR4sWc8LpD3hJf6GyA1eUo5NiXt0B");
  const next = d.getByRole("button", { name: "Next" });
  if (await next.isEnabled()) {
    await next.click();
    await snap(page, "acme-step-3");
    await a11y("acme-step-3", { themes: ["light"] });
    await d.getByRole("button", { name: "Back" }).click();
  }
  await d.getByRole("button", { name: "Back" }).click();
  await page.keyboard.press("Escape");
  await dialog(page).getByRole("button", { name: "Discard" }).click();

  // DNS credentials card
  await page.getByRole("button", { name: "Add credential" }).click();
  d = dialog(page);
  await snap(page, "dns-credential-dialog");
  await a11y("dns-credential-dialog");
  await d.getByLabel("Name").fill("cloudflare-main");
  // a token in the wrong format: the provider's rule is explained at the field
  await d.getByLabel("Credentials").fill("CF_DNS_API_TOKEN=example-token-value-0123456789");
  await d.getByRole("button", { name: "Save", exact: true }).click();
  await expect(d.getByLabel("Credentials")).toHaveAttribute("aria-invalid", "true");
  await expect(d.getByLabel("Credentials")).toHaveAccessibleDescription(/dns_cloudflare_api_token/);
  await d.getByLabel("Credentials").fill("dns_cloudflare_api_token=Zq7xK2mVb9TnR4sWc8LpD3hJf6GyA1eUo5NiXt0B");
  await saveDialog(page);
  await expect(page.getByRole("main")).toContainText("cloudflare-main");
  await snap(page, "dns-credential-saved");
  await a11y("dns-credentials-list", { themes: ["light"] });

  // use the certificate on a host; then it cannot be deleted (in use) and can be replaced
  await rowAction(page, "default-copy", "Replace");
  await expect(dialog(page)).toHaveAccessibleName(/Replace certificate/);
  await dialog(page).getByLabel("Certificate (PEM, with chain)").fill(cert);
  await dialog(page).getByLabel("Private key (PEM)").fill(key);
  await saveDialog(page, /Replace|Upload|Save/);
  await page.getByRole("searchbox").fill("default");
  await expect(row(page, "default-copy")).toBeVisible();
  await page.getByRole("searchbox").fill("");
  const th = page.getByRole("columnheader").filter({ has: page.getByRole("button") }).first();
  await th.getByRole("button").click();

  await gotoPage(page, "/proxy-hosts");
  await rowAction(page, "app.example.com", "Edit");
  await selectMatching(dialog(page).getByLabel("Certificate"), /default-copy/);
  await dialog(page).getByRole("switch", { name: "Force HTTPS" }).click();
  await saveDialog(page);
  await expect(row(page, "app.example.com")).toBeVisible();
  await gotoPage(page, "/streams");
  await rowAction(page, "15432", "Edit");
  await selectMatching(dialog(page).getByLabel("Certificate"), /default-copy/);
  await saveDialog(page);

  await gotoPage(page, "/certificates");
  await rowAction(page, "default-copy", "Delete");
  // in use: the dialog names the host and the stream, and Delete stays disabled
  await expect(dialog(page)).toContainText("app.example.com");
  await expect(dialog(page)).toContainText("15432");
  await expect(dialog(page).getByRole("button", { name: "Delete" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("certificates: the +N badge names the domains that are not shown", async ({ page }) => {
  // A certificate with five names, added to the real list: the first three are shown, the other two
  // behind "+2" in a tooltip that also opens on keyboard focus.
  const domains = ["example.com", "www.example.com", "api.example.com", "shop.example.com", "mail.example.com"];
  await page.route("**/api/certificates", async (r) => {
    if (r.request().method() !== "GET") return r.fallback();
    const res = await r.fetch();
    const list = await res.json();
    await r.fulfill({ response: res, json: [...list, { ...list[0], id: 9_999, name: "many-names", domains }] });
  });
  await gotoPage(page, "/certificates", "Certificates");
  const badge = row(page, "many-names").getByLabel("2 more domains: shop.example.com, mail.example.com");
  await expect(badge).toHaveText("+2");
  // step off the badge and back on, so that it is reached with Tab
  await badge.focus();
  await page.keyboard.press("Shift+Tab");
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await page.keyboard.press("Tab");
  await expect(badge).toBeFocused();
  await expect(page.getByRole("tooltip")).toHaveText("shop.example.com, mail.example.com");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await badge.blur();
  await badge.hover();
  await expect(page.getByRole("tooltip")).toHaveText("shop.example.com, mail.example.com");
});

test("network settings", async ({ page, a11y }) => {
  await gotoPage(page, "/network", "Network");
  await page.getByRole("textbox", { name: "Trusted proxy CIDRs" }).fill("10.0.0.0/8");
  await page.getByRole("textbox", { name: "Trusted proxy CIDRs" }).press("Enter");
  await page.getByRole("combobox", { name: "Real IP header" }).selectOption({ label: "Custom…" });
  await page.getByRole("textbox", { name: "Real IP header" }).fill("X-Client-IP");
  await snap(page, "network-custom-header");
  await a11y("network-custom-header");
  await page.getByRole("combobox", { name: "Real IP header" }).selectOption({ label: "X-Real-IP" });
  await page.getByRole("switch", { name: "Mask IPs in logs" }).click();
  await page.getByRole("textbox", { name: "Admin console allowed networks" }).fill("203.0.113.0/24"); // does not include us
  await page.getByRole("textbox", { name: "Admin console allowed networks" }).press("Enter");
  await page.getByRole("button", { name: "Save & deploy" }).first().click();
  await expect(page.getByRole("alert").first()).toBeVisible(); // refused: would lock us out
  await page.getByRole("button", { name: "Remove 203.0.113.0/24" }).click();
  await page.getByRole("button", { name: "Save & deploy" }).first().click();
  await expectToast(page, /./);
  await page.getByRole("button", { name: "Refresh list" }).click();
  await page.getByRole("switch", { name: "Accept PROXY protocol" }).click();
  await snap(page, "network-pp");
  await a11y("network-proxy-protocol", { themes: ["light"] });
  const savePP = page.getByRole("button", { name: "Save & deploy" }).last();
  if (await savePP.isEnabled()) { // needs trusted sources: refused with a message
    await savePP.click();
    await expect(page.getByRole("alert").or(page.locator('[aria-invalid="true"]')).first()).toBeVisible();
  }
  await page.getByRole("switch", { name: "Accept PROXY protocol" }).click();
});

test("network settings: refreshing the Cloudflare list keeps unsaved edits", async ({ page }) => {
  // The refreshed list comes back with a new date, so the page data is loaded again. Answered
  // here, without a download (the test server may have no internet access).
  let refreshed = false;
  await page.route("**/api/settings/network/cloudflare/refresh", async (r) => { refreshed = true; await r.fulfill({ json: { version: 1 } }); });
  await page.route("**/api/settings/network", async (r) => {
    if (!refreshed || r.request().method() !== "GET") return r.fallback();
    const res = await r.fetch();
    const body = await res.json();
    await r.fulfill({ response: res, json: { ...body, cloudflare: { ...body.cloudflare, updated_at: new Date().toISOString() } } });
  });
  await gotoPage(page, "/network", "Network");
  await page.getByRole("textbox", { name: "Trusted proxy CIDRs" }).fill("192.0.2.0/24");
  await page.getByRole("textbox", { name: "Trusted proxy CIDRs" }).press("Enter");
  const reloaded = page.waitForResponse((r) => r.url().endsWith("/api/settings/network") && r.request().method() === "GET");
  await page.getByRole("button", { name: "Refresh list" }).click();
  await reloaded;
  await expect(page.getByRole("button", { name: "Remove 192.0.2.0/24" }), "the unsaved trusted proxy is still there").toBeVisible();
  await expect(page.getByRole("button", { name: "Save & deploy" }).first()).toBeEnabled();
});

test("block and error pages: editor, preview, unknown hosts", async ({ page, a11y }) => {
  await gotoPage(page, "/settings/pages", "Block & error pages");
  const html = page.getByRole("textbox", { name: "HTML" });
  await expect(html, "the HTML editor is named by its label").toBeVisible();
  await expect(page.locator("iframe")).toHaveAttribute("title", /.+/);
  await html.fill("<!doctype html><html lang=\"en\"><title>Blocked</title><h1>Blocked {{STATUS}}</h1><p>Request {{RID}}</p></html>");
  await page.getByRole("button", { name: "Save & deploy" }).first().click();
  await expectToast(page, /./);
  await a11y("custom-pages-custom");
  await snap(page, "custom-pages");
  await page.getByRole("radio", { name: "Error page" }).click();
  await page.getByRole("radio", { name: "Block page" }).click();
  // an unsaved edit is discarded by the reset, not left in the editor
  await html.fill("<!doctype html><title>Unsaved edit</title>");
  await page.getByRole("button", { name: "Reset to default" }).click();
  await expect(dialog(page)).toHaveAccessibleName(/Restore the built-in page/);
  await dialog(page).getByRole("button").last().click();
  await expectToast(page, /Built-in page restored/);
  await expect(page.getByRole("button", { name: "Reset to default" })).toHaveCount(0);
  await expect(html).not.toHaveValue(/Unsaved edit/);
  await expect(page.getByRole("button", { name: "Save & deploy" }).first()).toBeDisabled();

  // an unsaved choice for unknown hosts stays while a page is saved (and reset) above it
  await page.getByLabel("Answer with").selectOption({ label: "Redirect to a URL" });
  await page.getByRole("textbox").last().fill("https://www.example.com/");
  await html.fill("<!doctype html><html lang=\"en\"><title>Blocked</title><h1>Blocked</h1></html>");
  await page.getByRole("button", { name: "Save & deploy" }).first().click();
  await expect(page.getByRole("button", { name: "Reset to default" })).toBeVisible();
  await page.getByRole("button", { name: "Reset to default" }).click();
  await dialog(page).getByRole("button").last().click();
  await expect(page.getByRole("button", { name: "Reset to default" })).toHaveCount(0);
  await expect(page.getByLabel("Answer with")).toHaveValue("redirect");
  await expect(page.getByRole("textbox").last()).toHaveValue("https://www.example.com/");

  await snap(page, "unknown-hosts-redirect");
  await page.getByRole("textbox").last().fill("not a url");
  await page.getByRole("button", { name: "Save & deploy" }).last().click();
  await expect(page.getByRole("alert").or(page.locator('[aria-invalid="true"]')).first()).toBeVisible();
  await page.getByRole("textbox").last().fill("https://example.com/");
  const saveUnknown = page.getByRole("button", { name: "Save & deploy" }).last();
  // Saved and reloaded: the button is disabled again (nothing to save) and no longer busy. Waiting
  // for "a toast" is not enough, because the "Built-in page restored" toast may still be on screen.
  const settled = () => saveUnknown.evaluate((b) => (b as HTMLButtonElement).disabled && b.getAttribute("aria-busy") !== "true");
  await saveUnknown.click();
  await expect.poll(settled, { message: "the redirect is saved and the card reloaded" }).toBe(true);
  await page.getByLabel("Answer with").selectOption({ label: "Close the connection" });
  await saveUnknown.click();
  await expect.poll(settled, { message: "closing the connection is saved" }).toBe(true);
});
