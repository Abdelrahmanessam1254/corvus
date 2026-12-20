import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { dateInput, defaultChoices, fromDateInput, inputFrom, previewSummary } from "../src/lib/suggest.ts";
import { warningsOf } from "../src/lib/exceptions.ts";

const sg = {
  detection: "exploits:sqli", category: "cat:sqli", host_id: 3, host: "a.example", method: "GET", path: "/item/42/find",
  pattern: "^/item/[^/]+/find$", client: "192.0.2.7", network: "192.0.2.0/24", warnings: [], name: "GET /item/42/find: exploits:sqli",
  review_at: "2027-03-20T12:00:00Z", ref: "0123456789abcdef0123456789abcdef", status: 403, ts: 1,
};

describe("inputFrom", () => {
  it("is the narrowest exception by default", () => {
    const b = inputFrom(sg, defaultChoices, "  search form  ", "2027-03-20T12:00:00.000Z");
    assert.equal(b.reason, "search form");
    assert.equal(b.scope, "hosts");
    assert.deepEqual(b.host_ids, [3]);
    assert.deepEqual(b.skips, ["exploits:sqli"]);
    assert.deepEqual(b.match.groups, [[
      { field: "http.path_normalized", operator: "eq", value: ["/item/42/find"] },
      { field: "http.method", operator: "in", value: ["GET"] },
    ]]);
    assert.deepEqual(b.origin, { kind: "suggest", ref: sg.ref });
    assert.deepEqual(warningsOf(b), []);
  });
  it("widens only as chosen", () => {
    const b = inputFrom(sg, { path: "pattern", skip: "category", method: false, client: "net" }, "r", null);
    assert.deepEqual(b.skips, ["cat:sqli"]);
    assert.deepEqual(b.match.groups[0], [
      { field: "http.path_normalized", operator: "matches", value: ["^/item/[^/]+/find$"] },
      { field: "ip.src", operator: "in", value: ["192.0.2.0/24"] },
    ]);
    const ip = inputFrom(sg, { ...defaultChoices, client: "ip" }, "r", null);
    assert.deepEqual(ip.match.groups[0][2], { field: "ip.src", operator: "in", value: ["192.0.2.7"] });
  });
  it("falls back when an alternative is missing", () => {
    const bare = { ...sg, pattern: undefined, category: undefined, client: undefined, network: undefined };
    const b = inputFrom(bare, { path: "pattern", skip: "category", method: true, client: "net" }, "r", null);
    assert.deepEqual(b.skips, ["exploits:sqli"]);
    assert.equal(b.match.groups[0][0].operator, "eq");
    assert.equal(b.match.groups[0].length, 2);
  });
  it("carries the body warning of body:encoded", () => {
    const b = inputFrom({ ...sg, detection: "body:encoded", category: undefined }, defaultChoices, "r", null);
    assert.deepEqual(warningsOf(b), ["body_off"]);
  });
});

describe("previewSummary", () => {
  const ans = (p, mode = "notable") => ({
    log_mode: mode, warnings: [],
    preview: { from: "", to: "", files: 7, scanned: 10, in_scope: 4, skipped: 4, refused: 4, clients: 10, later_banned: 0, other_detections: 0,
      attack_clients: 0, attack_share: 0, attack_warning: false, approx: [], samples: [], elapsed_ms: 1, ...p },
  });
  it("warns above 30% of the clients", () => {
    assert.equal(previewSummary(ans({ attack_clients: 3, attack_share: 0.3 })).attack, false);
    const s = previewSummary(ans({ attack_clients: 4, attack_share: 0.4, attack_warning: true }));
    assert.equal(s.attack, true);
    assert.equal(s.sharePct, 40);
  });
  it("reports partial runs, approximations and the notable mode", () => {
    const s = previewSummary(ans({ truncated: "time", approx: ["header"] }));
    assert.equal(s.partial, "time");
    assert.deepEqual(s.approx, ["header"]);
    assert.equal(s.notableOnly, true);
    assert.equal(previewSummary(ans({}, "all")).notableOnly, false);
    assert.equal(previewSummary(ans({ skipped: 0 })).none, true);
  });
});

describe("date inputs", () => {
  it("round-trips a review date", () => {
    const d = dateInput("2027-03-20T12:00:00Z");
    assert.match(d, /^2027-03-2[01]$/);
    assert.equal(dateInput(fromDateInput(d)), d);
    assert.equal(fromDateInput(""), null);
    assert.equal(fromDateInput("20-03-2027"), null);
    assert.equal(dateInput("nope"), "");
  });
});
