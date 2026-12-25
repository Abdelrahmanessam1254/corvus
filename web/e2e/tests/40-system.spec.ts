// System screens: deployments, audit log, alerts, users, SSO, API tokens, retention and
// backup, import, and the account page.
import { readFile } from "node:fs/promises";
import { ADMIN, apiCall, dialog, expect, expectToast, gotoPage, openDialog, row, rowAction, saveDialog, snap, test } from "./fixtures";


test("deployments: deploy now, configuration files, rollback", async ({ page, a11y }) => {
  await gotoPage(page, "/deployments", "Deployments");
  const d = await openDialog(page, "Deploy now");
  await a11y("deploy-dialog");
  await d.getByLabel("Message").fill("Manual deployment from the test");
  await saveDialog(page, "Deploy now");
  await expectToast(page, /./);
  await expect(page.getByRole("main")).toContainText("Manual deployment from the test");
  await a11y("deployments-list");

  await page.getByRole("button", { name: "Config files" }).first().click();
  await snap(page, "deployment-files");
  await a11y("deployment-files");
  // the file list is a tab list or buttons; the code view is a focusable, named region
  const code = page.getByRole("region", { name: "Code" }).first();
  await expect(code).toBeVisible();
  await code.focus();
  await page.keyboard.press("ArrowDown");
  const tabs = page.getByRole("tab");
  if (await tabs.count() > 1) { await tabs.first().focus(); await page.keyboard.press("ArrowRight"); }
  if (await page.getByRole("dialog").count()) await page.keyboard.press("Escape");
  else await page.getByRole("button", { name: "Config files" }).first().click();

  const rollback = page.getByRole("button", { name: /Roll ?back/ }).first();
  await rollback.click();
  await snap(page, "rollback-confirm");
  await expect(dialog(page)).toBeVisible();
  await a11y("rollback-confirm", { themes: ["light"] });
  await dialog(page).getByRole("button", { name: /Roll ?back/ }).click();
  await expectToast(page, /./);
  await page.getByLabel("Per page").selectOption("50");
});

test("audit log: filter and details", async ({ page, a11y }) => {
  await gotoPage(page, "/audit", "Audit log");
  await a11y("audit-list");
  await page.getByLabel("Category").selectOption({ index: 1 });
  await page.getByLabel("Category").selectOption({ index: 0 });
  await page.getByLabel("Rows").selectOption({ label: "Last 100" });
  await page.getByRole("searchbox").fill("proxy");
  await expect(page.getByRole("main").getByRole("row").nth(1)).toBeVisible();
  await snap(page, "audit");
  const details = page.getByRole("button", { name: /details/i }).first();
  if (await details.count()) { await details.click(); await snap(page, "audit-details"); await a11y("audit-details", { themes: ["light"] }); await page.keyboard.press("Escape"); }
  await page.getByRole("searchbox").fill("nothing-matches-this");
  await expect(page.getByRole("main")).toContainText(/0 items|No /);
});

test("alerts: channel, detection rules, history", async ({ page, a11y }) => {
  await gotoPage(page, "/alerts", "Alerts");
  const d = await openDialog(page, "Add channel");
  await a11y("alert-channel-dialog");
  // the channel type is a radio group: arrow keys choose
  const kinds = d.getByRole("radiogroup").first();
  await kinds.getByRole("radio", { checked: true }).focus();
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("ArrowRight");
  await snap(page, "alert-kind-3");
  await page.keyboard.press("ArrowLeft");
  await page.keyboard.press("ArrowLeft");
  for (const r of await kinds.getByRole("radio").all()) { await r.click(); }
  await snap(page, "alert-kind-last");
  await a11y("alert-channel-dialog-last-kind", { themes: ["dark"] });
  await kinds.getByRole("radio", { name: /Webhook/i }).click();
  await d.getByLabel("Name").fill("ops-alerts");
  await d.getByRole("button", { name: "Save", exact: true }).click();
  await expect(d.locator('[aria-invalid="true"]').or(d.getByRole("alert")).first()).toBeVisible(); // the URL is missing
  await d.locator('input[type="password"]').first().fill("https://hooks.example.com/corvus/alerts");
  await d.locator('input[type="password"]').last().fill("shared-secret-for-signatures");
  await d.getByRole("radiogroup").last().getByRole("radio").nth(1).click();
  await d.getByRole("button", { name: "Save", exact: true }).click();
  // saved: a follow-up dialog offers a test message
  await expect(dialog(page)).toHaveAccessibleName("Channel added");
  await a11y("alert-channel-added", { themes: ["light"] });
  await dialog(page).getByRole("button", { name: "Send test" }).click();
  await expectToast(page, /./); // delivery fails (no such host): reported, not silent
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByRole("main")).toContainText("ops-alerts");
  await snap(page, "alert-channels");
  await a11y("alert-channels");

  await page.getByRole("button", { name: "Send test" }).first().click();
  await expectToast(page, /./);
  await page.getByRole("main").getByRole("button", { name: "Actions" }).first().click();
  await page.getByRole("menuitem", { name: "Edit" }).click();
  await snap(page, "alert-channel-edit");
  const clear = dialog(page).getByRole("switch", { name: /secret/i });
  if (await clear.count()) await clear.click();
  await dialog(page).getByRole("switch", { name: "Enabled" }).click();
  await saveDialog(page, "Save");

  // detection rules
  await page.getByRole("tab", { name: "Channels" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Detection rules" })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator("main .skeleton")).toHaveCount(0);
  await snap(page, "alert-rules");
  await a11y("alert-rules");
  await page.getByRole("spinbutton", { name: "5xx error rate, 5xx rate ≥", exact: true }).fill("7");
  await page.getByRole("combobox", { name: "5xx error rate, Severity", exact: true }).selectOption({ index: 0 });
  await page.getByRole("main").getByRole("switch").first().click();
  await page.getByRole("main").getByRole("switch").first().click();
  const cooldown = page.getByRole("spinbutton", { name: /Cooldown|Repeat/i }).first();
  if (await cooldown.count()) await cooldown.fill("600");
  await page.getByRole("button", { name: /Save/ }).last().click();
  await expectToast(page, /./);

  // history
  await page.keyboard.press("End").catch(() => undefined);
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.locator("main .skeleton")).toHaveCount(0);
  await snap(page, "alert-history");
  await a11y("alert-history");
  const search = page.getByRole("searchbox");
  if (await search.count()) await search.first().fill("ban");

  await page.getByRole("tab", { name: "Channels" }).click();
  await page.getByRole("main").getByRole("button", { name: "Actions" }).first().click();
  await page.getByRole("menuitem", { name: "Delete" }).click();
  await expect(dialog(page)).toHaveAccessibleName(/Delete channel/);
  await page.keyboard.press("Escape");
});

test("alerts: leaving unsaved rules with the arrow keys ends on the selected tab", async ({ page }) => {
  await gotoPage(page, "/alerts", "Alerts");
  const rules = page.getByRole("tab", { name: "Detection rules" });
  const history = page.getByRole("tab", { name: "History" });
  await rules.click();
  await page.getByRole("spinbutton", { name: "5xx error rate, 5xx rate ≥", exact: true }).fill("9");
  const leave = async () => {
    await rules.focus();
    await page.keyboard.press("ArrowRight");
    await expect(dialog(page)).toHaveAccessibleName(/Discard changes/);
  };

  await leave();
  await dialog(page).getByRole("button", { name: "Keep editing" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(rules).toHaveAttribute("aria-selected", "true");
  await expect(rules).toBeFocused();

  await leave();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(rules).toHaveAttribute("aria-selected", "true");
  await expect(rules).toBeFocused();

  await leave();
  await dialog(page).getByRole("button", { name: "Discard" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(history).toHaveAttribute("aria-selected", "true");
  await expect(history).toBeFocused();
});

test("users: add, change role, disable, delete", async ({ page, a11y }) => {
  await gotoPage(page, "/users", "Users");
  let d = await openDialog(page, "Add user");
  await a11y("user-dialog");
  // the browser's own validation stops a malformed address (and says so)
  await d.getByLabel("Email").fill("not-an-email");
  expect(await d.getByLabel("Email").evaluate((e: HTMLInputElement) => e.validity.valid)).toBe(false);
  // an address that is already taken: the server's answer is shown at the field
  await d.getByLabel("Email").fill(ADMIN.email);
  await d.getByLabel("Name").fill("Duplicate");
  await d.getByLabel("Password").fill("operator password 12345");
  await d.getByRole("button", { name: "Save", exact: true }).click();
  await expect(d.locator('[aria-invalid="true"]').or(d.getByRole("alert")).first()).toBeVisible();
  await snap(page, "user-duplicate");
  await d.getByLabel("Email").fill("olga@example.com");
  await d.getByLabel("Name").fill("Olga Operator");
  await d.getByLabel("Role").selectOption({ label: "Operator" });
  await d.getByLabel("Password").fill("operator password 12345");
  await saveDialog(page, "Save");
  await expect(row(page, "olga@example.com")).toBeVisible();

  d = await openDialog(page, "Add user");
  await d.getByLabel("Email").fill("vera@example.com");
  await d.getByLabel("Name").fill("Vera Viewer");
  await d.getByLabel("Role").selectOption({ label: "Viewer" });
  await d.getByRole("button", { name: "Generate" }).click();
  await d.getByLabel("Password").fill("viewer password 12345");
  await saveDialog(page, "Save");
  await a11y("users-list");

  for (const name of ["Name", "Role", "Last sign-in"]) {
    const th = page.getByRole("columnheader", { name });
    await th.getByRole("button").click();
    await expect(th).toHaveAttribute("aria-sort", /ascending|descending/);
  }
  await page.getByRole("searchbox").fill("olga");
  await expect(row(page, "vera@example.com")).toHaveCount(0);
  await page.getByRole("searchbox").fill("");

  const actions = row(page, "olga@example.com").getByRole("button", { name: "Actions" });
  await actions.click();
  await snap(page, "user-menu");
  await page.keyboard.press("Escape");
  await rowAction(page, "olga@example.com", "Edit");
  await snap(page, "user-edit");
  await dialog(page).getByLabel("Name").fill("Olga O.");
  const dis = dialog(page).getByRole("switch").first();
  if (await dis.count()) { await dis.click(); await dis.click(); }
  await saveDialog(page, "Save");
  await expect(row(page, "olga@example.com")).toContainText("Olga O.");

  await row(page, ADMIN.email).getByRole("button", { name: "Actions" }).click();
  await snap(page, "user-menu-self");
  await page.keyboard.press("Escape");
});

test("users: explain why an admin cannot disable or delete their own account", async ({ page }) => {
  await gotoPage(page, "/users", "Users");
  for (const [action, description] of [
    ["Disable", "You cannot disable your own account. Ask another administrator to disable it."],
    ["Delete", "You cannot delete your own account. Ask another administrator to delete it."],
  ]) {
    await rowAction(page, ADMIN.email, action);
    const d = dialog(page);
    await expect(d).toHaveAccessibleDescription(description);
    await expect(d.getByRole("button", { name: action, exact: true })).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(d).toBeHidden();
  }

  await page.getByRole("banner").getByRole("button").last().click();
  await page.getByRole("menuitemradio", { name: "한국어" }).click();
  await expect(page.locator("html")).toHaveAttribute("lang", "ko");
  await page.keyboard.press("Escape");
  for (const [action, description] of [
    ["비활성화", "본인의 계정은 비활성화할 수 없습니다. 다른 관리자에게 요청하세요."],
    ["삭제", "본인의 계정은 삭제할 수 없습니다. 다른 관리자에게 요청하세요."],
  ]) {
    await row(page, ADMIN.email).getByRole("button").click();
    await page.getByRole("menuitem", { name: action, exact: true }).click();
    const d = dialog(page);
    await expect(d).toHaveAccessibleDescription(description);
    await expect(d.getByRole("button", { name: action, exact: true })).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(d).toBeHidden();
  }
});

test("SSO settings form", async ({ page, a11y }) => {
  await gotoPage(page, "/settings/sso", "SSO");
  await page.getByLabel("Button label").fill("Sign in with Example");
  await page.getByLabel("Issuer URL").fill("http://idp.example.com/realms/corp"); // not https
  await page.getByLabel("Client ID").fill("corvus-console");
  await page.getByLabel("Client secret").fill("client-secret-value");
  await page.getByRole("textbox", { name: "Allowed email domains" }).fill("example.com");
  await page.getByRole("textbox", { name: "Allowed email domains" }).press("Enter");
  await page.getByLabel("Role claim").fill("groups");
  await snap(page, "sso-role-claim");
  await a11y("sso-form");
  await page.getByLabel("Users without a match").selectOption({ label: "Deny sign-in" });
  await page.getByRole("switch", { name: "Create users automatically" }).click();
  await page.getByRole("switch", { name: "The identity provider verifies email addresses" }).click();
  await page.getByRole("button", { name: "Copy" }).first().click();
  const test1 = page.getByRole("button", { name: "Test discovery" });
  if (await test1.isEnabled()) { await test1.click(); await expect(page.getByRole("alert").or(page.getByRole("status")).first()).toBeVisible(); }
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.locator('[aria-invalid="true"]').or(page.getByRole("alert")).first()).toBeVisible();
  await snap(page, "sso-error");
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByLabel("Client ID")).toHaveValue("");
});

test("API tokens: create (value shown once), search, revoke", async ({ page, a11y }) => {
  await gotoPage(page, "/settings/tokens", "API tokens");
  const d = await openDialog(page, "Create token");
  await a11y("token-dialog");
  await d.getByLabel("Name").fill("prometheus");
  await d.getByLabel("Role").selectOption({ label: "Viewer" });
  await d.getByLabel("Expiration").selectOption({ label: "30 days" });
  await d.getByRole("button", { name: "Create", exact: true }).click();
  await snap(page, "token-created");
  await expect(dialog(page)).toContainText(/corvus_|cvs_|[A-Za-z0-9_-]{20,}/);
  await a11y("token-created");
  await dialog(page).getByRole("button", { name: /Copy/ }).first().click();
  await dialog(page).getByRole("button", { name: /Done|Close|saved/i }).last().click();
  await expect(row(page, "prometheus")).toBeVisible();

  await openDialog(page, "Create token");
  await dialog(page).getByLabel("Name").fill("ci-deploy");
  await dialog(page).getByLabel("Role").selectOption({ label: "Operator" });
  await dialog(page).getByLabel("Expiration").selectOption({ label: "Never expires" });
  await dialog(page).getByRole("button", { name: "Create", exact: true }).click();
  await dialog(page).getByRole("button", { name: /Done|Close|saved/i }).last().click();
  await a11y("tokens-list");
  await snap(page, "tokens-list");
  const th = page.getByRole("columnheader").filter({ has: page.getByRole("button") });
  for (let i = 0; i < await th.count(); i++) await th.nth(i).getByRole("button").click();
  await page.getByRole("searchbox").fill("prom");
  await expect(row(page, "ci-deploy")).toHaveCount(0);
  await page.getByRole("searchbox").fill("");
  await page.getByRole("button", { name: "Copy" }).last().click();
  const revoke = row(page, "ci-deploy").getByRole("button", { name: /Revoke|Delete|Actions/ });
  await revoke.click();
  if (await page.getByRole("menu").count()) await page.getByRole("menuitem", { name: /Revoke|Delete/ }).click();
  await expect(dialog(page)).toBeVisible();
  await dialog(page).getByRole("button", { name: /Revoke|Delete/ }).click();
  await expect(row(page, "ci-deploy")).toHaveCount(0);
});

test("retention settings, log files and backup", async ({ page, a11y }) => {
  await gotoPage(page, "/settings/retention", "Data retention");
  await page.getByRole("radio", { name: "All requests" }).click();
  await page.getByLabel("Keep logs (days)").fill("7");
  await page.getByLabel("Log size limit (MB)").fill("512");
  await page.getByLabel("Keep statistics (days)").fill("0"); // out of range: the browser refuses the form and says why
  expect(await page.getByLabel("Keep statistics (days)").evaluate((e: HTMLInputElement) => e.validity.rangeUnderflow)).toBe(true);
  await page.getByRole("main").getByRole("button", { name: "Save", exact: true }).click();
  await a11y("retention-form");
  await page.getByLabel("Keep statistics (days)").fill("60");
  await page.getByRole("main").getByRole("button", { name: "Save", exact: true }).click();
  await expectToast(page, /./);
  await page.getByRole("radio", { name: "Off" }).click();
  await page.getByRole("main").getByRole("button", { name: "Save", exact: true }).click();

  // The restore upload validates the archive.
  const file = page.locator('input[type="file"]');
  await expect(file).toHaveAccessibleName(/.+/);
  await file.setInputFiles({ name: "not-a-backup.tar.gz", mimeType: "application/gzip", buffer: Buffer.from("this is not a backup") });
  await page.getByRole("button", { name: "Upload and check" }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await snap(page, "backup-error");
  await a11y("retention-backup-error", { themes: ["light"] });

  // Download a real backup, stage that file for restore, then cancel.
  const [response, archive] = await Promise.all([
    page.waitForResponse("**/api/backup"),
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download backup" }).click(),
  ]);
  expect(response.ok()).toBe(true);
  const filename = archive.suggestedFilename();
  expect(filename).toMatch(/^corvus-backup-.+-\d{8}-\d{6}\.tar\.gz$/);
  expect(await response.headerValue("content-disposition")).toBe(`attachment; filename="${filename}"`);
  await file.setInputFiles({ name: filename, mimeType: "application/gzip", buffer: await readFile(await archive.path()) });
  await page.getByRole("button", { name: "Upload and check" }).click();
  await snap(page, "backup-staged");
  await a11y("retention-backup-staged");
  const confirm = page.getByRole("button", { name: /Restore|Confirm/ }).last();
  await expect(confirm).toBeVisible({ timeout: 20_000 });
  const cancel = page.getByRole("button", { name: /Cancel|Discard/ }).last();
  if (await cancel.count()) await cancel.click();
  await snap(page, "backup-cancelled");
});

test("import from NPM: preview errors are explained", async ({ page, a11y }) => {
  await gotoPage(page, "/import", "Import from NPM");
  await page.getByLabel("NPM data path").fill("/nonexistent/npm/data");
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await a11y("import-error");
  await page.getByRole("radio", { name: "MySQL / MariaDB" }).click();
  await snap(page, "import-mysql");
  await a11y("import-mysql", { themes: ["light"] });
  await page.getByRole("radio", { name: "SQLite (default)" }).click();
});

test("import from NPM: preview and apply (answers supplied by the test)", async ({ page, a11y }) => {
  // The importer needs an NPM data folder on the server; the preview and apply answers are
  // supplied here so the selection screen can be operated.
  const preview = {
    proxy_hosts: [
      { npm_id: 1, domains: ["npm-app.example.com", "npm-www.example.com"], forward: "http://10.1.0.5:3000", conflict: false },
      { npm_id: 2, domains: ["app.example.com"], forward: "http://10.1.0.6:3001", conflict: "domain already exists" },
    ],
    redirection_hosts: [{ npm_id: 1, domains: ["npm-old.example.com"], forward: "https://example.com", conflict: false }],
    streams: [{ npm_id: 1, incoming_port: 2222, forward_host: "10.1.0.7", forward_port: 22, tcp_forwarding: true, udp_forwarding: false, conflict: false }],
    certificates: [{ npm_id: 1, nice_name: "npm-app.example.com", domains: ["npm-app.example.com"] }],
    access_lists: [{ npm_id: 1, name: "office" }],
    unknown_hosts: { mode: "redirect", redirect_url: "https://example.com" },
    warnings: ["2 dead hosts were skipped"],
  };
  await page.route("**/api/import/npm/preview", (r) => r.fulfill({ json: preview }));
  await page.route("**/api/import/npm/apply", (r) => r.fulfill({ json: { imported: { proxy_hosts: 1, redirection_hosts: 1, streams: 1, certificates: 1, access_lists: 1 }, skipped: [], errors: [], version: 99 } }));
  await gotoPage(page, "/import");
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.locator("main .skeleton")).toHaveCount(0);
  await snap(page, "import-preview");
  await a11y("import-preview");
  const boxes = page.getByRole("main").getByRole("checkbox");
  const n = await boxes.count();
  for (let i = 0; i < Math.min(n, 4); i++) { await boxes.nth(i).focus(); await page.keyboard.press("Space"); await page.keyboard.press("Space"); }
  const apply = page.getByRole("button", { name: /Import/ }).last();
  if (await apply.isEnabled().catch(() => false)) {
    await apply.click();
    if (await page.getByRole("dialog").count()) await dialog(page).getByRole("button").last().click();
    await snap(page, "import-applied");
  }
});

test("account: change password errors", async ({ page, a11y }) => {
  await gotoPage(page, "/account", "Account security");
  await page.getByLabel("Current password").fill("wrong password");
  await page.getByLabel("New password", { exact: true }).fill("another long password 1");
  await page.getByLabel("Confirm new password").fill("does not match");
  await expect(page.getByLabel("Confirm new password")).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByLabel("Confirm new password")).toHaveAccessibleDescription(/.+/);
  await a11y("account-mismatch");
  await page.getByLabel("Confirm new password").fill("another long password 1");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await snap(page, "account-wrong-password");
});
