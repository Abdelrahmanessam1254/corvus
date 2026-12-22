import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const read = (p) => readFileSync(new URL(`../src/${p}`, import.meta.url), "utf8");
const hosts = read("components/hosts.tsx");
const certs = read("pages/Certificates.tsx");
const proxy = read("pages/ProxyHosts.tsx");
const redir = read("pages/RedirectionHosts.tsx");

describe("MoreDomains", () => {
  it("lists the domains after the ones already shown, one by default", () => {
    assert.match(hosts, /export function MoreDomains\(\{ domains, shown = 1 \}/);
    assert.ok(hosts.includes("if (domains.length <= shown) return null;"));
    assert.ok(hosts.includes("const rest = domains.slice(shown);"));
  });

  it("names the hidden domains in the badge's accessible name", () => {
    assert.ok(hosts.includes('aria-label={`${t("moreDomains", { n: rest.length })}: ${rest.join(", ")}`}'));
  });

  it("is used on the Certificates page after the three domains shown there", () => {
    assert.ok(certs.includes("c.domains.slice(0, 3)"));
    assert.ok(certs.includes("<MoreDomains domains={c.domains} shown={3} />"));
    assert.ok(!certs.includes("+{c.domains.length - 3}"), "no bare +N badge left on the Certificates page");
  });

  it("keeps the host lists at one domain shown", () => {
    for (const page of [proxy, redir]) assert.ok(page.includes("<MoreDomains domains={h.domains} />"));
  });
});
