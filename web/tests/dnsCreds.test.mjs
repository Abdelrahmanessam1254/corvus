import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { autoCredName, credRows } from "../src/lib/dnsCreds.ts";

const providers = [
  { id: "cloudflare", name: "Cloudflare" },
  { id: "duckdns", name: "DuckDNS" },
];
const credential = (name) => ({ name });

describe("autoCredName", () => {
  it("increments the suffix until the name is free", () => {
    const saved = [credential("Cloudflare"), credential("Cloudflare 2")];
    assert.equal(autoCredName(saved, providers, "cloudflare"), "Cloudflare 3");
  });

  it("uses the provider display name when it has no saved credential", () => {
    assert.equal(autoCredName([], providers, "duckdns"), "DuckDNS");
  });

  it("falls back to the provider id when the provider is not listed", () => {
    assert.equal(autoCredName([], providers, "unknown-dns"), "unknown-dns");
  });
});

describe("credRows", () => {
  it("keeps four rows for a one-line token", () => {
    assert.equal(credRows("dns_duckdns_token=x"), 4);
  });

  it("grows with a multi-line template or pasted key JSON, up to 14 rows", () => {
    assert.equal(credRows("a\nb\nc\nd\ne\nf\ng\nh\ni"), 9);
    assert.equal(credRows("{\n".repeat(40)), 14);
  });
});
