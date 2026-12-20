// Proxy hosts: the main workflow of the console, driven mostly with the keyboard.
import { checkDialogKeyboard, dialog, expect, expectToast, focused, gotoPage, openDialog, row, rowAction, saveDialog, snap, test } from "./fixtures";


test("add a proxy host with the keyboard only; dialog traps focus and returns it", async ({ page, a11y }) => {
  await gotoPage(page, "/proxy-hosts", "Proxy hosts");
  const add = page.getByRole("main").getByRole("button", { name: "Add proxy host" }).first();
  await checkDialogKeyboard(page, add);

  await add.focus();
  await page.keyboard.press("Enter");
  const d = dialog(page);
  await expect(d).toBeVisible();
  await expect(d).toHaveAccessibleName("Add proxy host");
  await expect(d).toHaveAccessibleDescription(/domains, forward target/i);
  await a11y("proxy-host-add-dialog");

  // Tab from the top of the dialog to the first field
  for (let i = 0; i < 4 && !(await d.getByRole("textbox", { name: "Domains" }).evaluate((el) => el === document.activeElement)); i++) await page.keyboard.press("Tab");
  await expect(d.getByRole("textbox", { name: "Domains" })).toBeFocused();
  expect((await focused(page)).visibleIndicator, "the chip input shows which field has focus").toBe(true);
  await page.keyboard.type("app.example.com");
  await page.keyboard.press("Enter");
  await page.keyboard.type("www.example.com,");
  await expect(d.getByRole("button", { name: /remove app\.example\.com/i })).toBeVisible();
  // Backspace on the empty input removes the last chip
  await page.keyboard.press("Backspace");
  await expect(d.getByRole("button", { name: /remove www\.example\.com/i })).toHaveCount(0);
  await page.keyboard.type("www.example.com");
  await page.keyboard.press("Tab"); // commits the chip, stays in the field
  await d.getByLabel("Host / IP").focus();
  await page.keyboard.type("10.0.0.5");
  await page.keyboard.press("Tab");
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("8080");
  await page.keyboard.press("Enter"); // submits the form
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expectToast(page, /./);
  await expect(row(page, "app.example.com")).toBeVisible();
  await a11y("proxy-hosts-list");
});

test("validation errors are tied to their fields, announced, and focus moves to the first one", async ({ page, a11y }) => {
  await gotoPage(page, "/proxy-hosts");
  const d = await openDialog(page, "Add proxy host");
  await d.getByRole("textbox", { name: "Domains" }).fill("app.example.com"); // already used
  await d.getByLabel("Host / IP").fill("bad host name!");
  await d.getByRole("button", { name: "Save & deploy" }).click();
  const invalid = d.locator('[aria-invalid="true"]').first();
  await expect(invalid).toBeVisible();
  const alert = d.getByRole("alert").first();
  await expect(alert).toBeVisible();
  await expect(alert).not.toBeEmpty();
  // the field's error text is its accessible description
  const described = d.locator('input[aria-invalid="true"][aria-describedby]').first();
  await expect(described).toHaveAccessibleDescription(/.+/);
  await expect.poll(async () => page.evaluate(() => !!document.activeElement?.closest('[aria-invalid="true"]')), { message: "focus moves to the first invalid field" }).toBe(true);
  await a11y("proxy-host-dialog-errors");
  await snap(page, "proxy-host-errors");

  // Closing a changed form asks first; the confirmation is a dialog of its own
  await page.keyboard.press("Escape");
  const confirm = dialog(page);
  await expect(confirm).toHaveAccessibleName(/Discard changes/);
  await a11y("discard-confirm");
  await confirm.getByRole("button", { name: "Keep editing" }).click();
  await expect(d.getByLabel("Host / IP")).toHaveValue("bad host name!");
  // Back in the form when focus is back where it was. Not before: the form only takes Escape
  // again once it is the top layer, a moment after the confirmation has gone.
  await expect(d.getByLabel("Host / IP"), "focus returns to the field Escape was pressed in").toBeFocused();
  await page.keyboard.press("Escape");
  await dialog(page).getByRole("button", { name: "Discard" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
});

test("every option of the proxy host form is operable and labelled", async ({ page, a11y }) => {
  await gotoPage(page, "/proxy-hosts");
  const d = await openDialog(page, "Add proxy host");
  await d.getByRole("textbox", { name: "Domains" }).fill("shop.example.com");
  await d.getByRole("textbox", { name: "Domains" }).press("Enter");

  // serve a page instead of forwarding
  await d.getByRole("radio", { name: "Serve a page" }).click();
  await snap(page, "proxy-host-page");
  await a11y("proxy-host-serve-page", { themes: ["light"] });
  await d.getByRole("radio", { name: "Forward to a service" }).click();

  await d.getByRole("radio", { name: "https" }).click();
  await d.getByLabel("Host / IP").fill("10.0.0.6");
  await d.getByRole("spinbutton", { name: "Port", exact: true }).fill("8443");
  await d.getByRole("button", { name: "Add backend" }).click();
  const backend = d.getByRole("group", { name: "Backend 2" });
  await expect(backend).toBeVisible();
  await backend.getByRole("textbox").first().fill("10.0.0.7");
  await backend.getByRole("spinbutton").fill("8443");

  // custom locations
  await d.getByText("Custom locations").first().click();
  await snap(page, "proxy-host-locations");
  const addLoc = d.getByRole("button", { name: /Add location/i });
  if (await addLoc.count()) {
    await addLoc.first().click();
    await d.getByLabel("Host / IP").last().fill("10.0.0.8"); // the location's own upstream
    await snap(page, "proxy-host-location-added");
  }

  await d.getByLabel("Security headers").selectOption("Strict");
  await d.getByRole("radio", { name: "Cloudflare" }).click();
  await d.getByRole("radio", { name: "Trusted proxies" }).click();
  await d.getByRole("radio", { name: "Direct" }).click();

  // password protection, then the login page
  await d.getByRole("radio", { name: "Password protection" }).click();
  await snap(page, "proxy-host-basic");
  await d.getByRole("textbox", { name: "Username" }).first().fill("alice");
  await d.getByLabel("Password", { exact: true }).first().fill("s3cret-password");
  await d.getByRole("radio", { name: "Login page" }).click();
  await snap(page, "proxy-host-login");
  await a11y("proxy-host-login-options", { themes: ["light"] });
  await d.getByRole("radio", { name: "Sign-in users" }).click();
  await d.getByRole("radio", { name: "One PIN or password" }).click();
  await d.getByRole("radio", { name: "Password protection" }).click();

  await d.getByRole("radio", { name: "Block", exact: true }).click();
  await d.getByLabel("Inspection size limit (KiB)").fill("512");

  // under attack mode
  await d.getByRole("radiogroup", { name: "Mode" }).getByRole("radio", { name: "Automatic" }).click();
  await snap(page, "proxy-host-ua");
  await a11y("proxy-host-under-attack", { themes: ["dark"] });
  await d.getByRole("radiogroup", { name: "Mode" }).getByRole("radio", { name: "Always on" }).click();
  await d.getByRole("radiogroup", { name: "Mode" }).getByRole("radio", { name: "Off" }).click();

  await d.getByLabel("Maximum upload size").fill("250");
  await d.getByLabel("Upstream timeout").fill("120");
  await d.getByRole("switch", { name: "Compression", exact: true }).click();
  await d.getByLabel("Advanced nginx config").fill("add_header X-Test 1;");
  await d.getByLabel("Notes").fill("Shop frontend");
  await d.getByRole("switch", { name: "WebSocket support" }).press("Space");
  await expect(d.getByRole("switch", { name: "WebSocket support" })).not.toBeChecked();

  // "Request a new certificate" shows the Let's Encrypt fields (not submitted: no ACME server here)
  await d.getByLabel("Certificate", { exact: true }).selectOption({ label: "Request a new certificate (Let's Encrypt)" });
  await snap(page, "proxy-host-acme");
  await a11y("proxy-host-acme-fields", { themes: ["light"] });
  // HTTP/3 needs a certificate: available with one, switched off again when it is removed
  const h3 = d.getByRole("switch", { name: "HTTP/3", exact: true });
  await expect(h3).toBeEnabled();
  await h3.click();
  await expect(h3).toBeChecked();
  await d.getByLabel("Certificate", { exact: true }).selectOption({ label: "None" });
  await expect(h3).not.toBeChecked();
  await expect(h3).toBeDisabled();

  // connection check runs against the forward target (nothing listens there: a failure is reported in text)
  const check = d.getByRole("button", { name: "Check connection" }).first();
  if (await check.isEnabled()) {
    await check.click();
    await expect(d.locator("[aria-live]").filter({ hasText: /reachable/i }).first(), "the result is announced (live region) and given as text").toBeVisible({ timeout: 20_000 });
    await snap(page, "proxy-host-conncheck");
  }

  await saveDialog(page);
  await expect(row(page, "shop.example.com")).toBeVisible();
});

test("list: search, sort, switch, row menu, edit, delete — all from the keyboard", async ({ page, a11y }) => {
  await gotoPage(page, "/proxy-hosts");
  // sortable column header: a button, state exposed with aria-sort
  const th = page.getByRole("columnheader", { name: /Domains/ });
  await expect(th).toHaveAttribute("aria-sort", "none");
  await th.getByRole("button").focus();
  await page.keyboard.press("Enter");
  await expect(th).toHaveAttribute("aria-sort", "ascending");
  await page.keyboard.press("Space");
  await expect(th).toHaveAttribute("aria-sort", "descending");
  await page.keyboard.press("Enter");
  await expect(th).toHaveAttribute("aria-sort", "none");

  await page.getByRole("searchbox").fill("shop");
  await expect(row(page, "app.example.com")).toHaveCount(0);
  await expect(row(page, "shop.example.com")).toBeVisible();
  await page.getByRole("button", { name: "Clear" }).click();
  await expect(row(page, "app.example.com")).toBeVisible();

  // the row's on/off switch has a name and works with Space
  const sw = row(page, "app.example.com").getByRole("switch");
  await expect(sw).toHaveAccessibleName(/.+/);
  await sw.focus();
  await page.keyboard.press("Space");
  await expect(sw).not.toBeChecked();
  await expectToast(page, /./);
  await expect(sw).toBeEnabled();
  await sw.press("Space");
  await expect(sw).toBeChecked();

  // row menu
  const trigger = row(page, "app.example.com").getByRole("button", { name: "Actions" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("menu")).toBeVisible();
  await a11y("row-menu");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toBeHidden();
  await expect(trigger).toBeFocused();

  await rowAction(page, "app.example.com", "Edit");
  const d = dialog(page);
  await expect(d).toHaveAccessibleName(/app\.example\.com|Edit/);
  await d.getByRole("spinbutton", { name: "Port", exact: true }).fill("9090");
  await saveDialog(page);
  await expect(row(page, "app.example.com")).toContainText("9090");

  await rowAction(page, "shop.example.com", "Edit");
  await snap(page, "proxy-host-edit-shop");
  await expect(dialog(page).getByLabel("Notes")).toHaveValue("Shop frontend");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // The test browser refuses the Clipboard API, so this goes through the fallback, which must
  // leave focus alone: it comes back to the menu button, not to <body> or a hidden field.
  await rowAction(page, "app.example.com", "Copy domain");
  await expectToast(page, "Copied to clipboard");
  await expect(trigger).toBeFocused();
  // The same on a console served over plain HTTP, where there is no Clipboard API at all.
  await page.evaluate(() => Object.defineProperty(navigator, "clipboard", { value: undefined, configurable: true }));
  await rowAction(page, "app.example.com", "Copy domain");
  await expect(trigger).toBeFocused();

  // delete: a confirmation dialog; Escape cancels and returns to the list
  await rowAction(page, "shop.example.com", "Delete");
  const confirm = dialog(page);
  await expect(confirm).toHaveAccessibleName(/Delete proxy host/);
  await a11y("delete-confirm");
  await page.keyboard.press("Escape");
  await expect(row(page, "shop.example.com")).toBeVisible();
  await rowAction(page, "shop.example.com", "Delete");
  await dialog(page).getByRole("button", { name: "Delete" }).click();
  await expect(row(page, "shop.example.com")).toHaveCount(0);
});
