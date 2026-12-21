import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import {
  CATEGORIES, DETECTIONS, SKIP_GROUPS, WARN_CLASSES, blankWhere, confirmRequired, excParts, groupFromWhere, isEvasion, isRequestId,
  labelKey, warningsOf, whereErrors, whereFromGroup,
} from "../src/lib/exceptions.ts";
import { koExceptions } from "../src/locales/exceptions.i18n.ts";
import { exceptionsStrings as en } from "../src/locales/en/exceptions.ts";

const vocab = JSON.parse(readFileSync(new URL("../src/lib/detections.gen.json", import.meta.url), "utf8"));

describe("exception vocabulary", () => {
  it("every id, category, group and warning class has an English and a Korean label", () => {
    const keys = [
      ...vocab.entries.map((e) => labelKey(e.id)),
      ...vocab.categories.map((c) => labelKey(`cat:${c}`)),
      ...SKIP_GROUPS.map((g) => `excGroup_${g.key}`),
      ...WARN_CLASSES.flatMap((c) => [`warn_${c}`, `badge_${c}`]),
      ..."abcrw".split("").map((f) => `excFlag_${f}`),
    ];
    const missing = keys.filter((k) => !koExceptions[k] || !en[k]);
    assert.deepEqual(missing, [], `labels missing: ${missing.join(", ")}`);
  });
  it("Korean and English define the same keys", () => {
    assert.deepEqual(Object.keys(en).sort(), Object.keys(koExceptions).sort());
  });
  it("is the generated vocabulary, with every entry in a group of the editor", () => {
    assert.equal(DETECTIONS.length, vocab.entries.length);
    assert.deepEqual(CATEGORIES, vocab.categories);
    const grouped = SKIP_GROUPS.flatMap((g) => g.ids).sort();
    assert.deepEqual(grouped, vocab.entries.map((e) => e.id).sort());
  });
  it("evasion results are never skippable", () => {
    for (const e of vocab.entries) assert.equal(isEvasion(e.id), e.kind === "evasion", e.id);
    for (const e of vocab.entries.filter((x) => x.kind === "evasion")) assert.equal(e.skippable, false);
    assert.equal(isEvasion("body:php-object"), false);
  });
  it("label keys are valid identifiers", () => {
    assert.equal(labelKey("exploits:php-cgi"), "exc_exploits_php_cgi");
    assert.equal(labelKey("body:too_large"), "exc_body_too_large");
  });
});

describe("exception confirmations", () => {
  const path = { field: "http.path_normalized", operator: "under", value: ["/api"] };
  it("mirror validate.ExceptionWarnings", () => {
    // challenge also skips the under-attack challenge
    assert.deepEqual(warningsOf({ scope: "hosts", skips: ["challenge"], match: { groups: [[path]] } }), ["capacity_hole"]);
    assert.deepEqual(warningsOf({ scope: "hosts", skips: ["exploits:sqli", "autoban"], match: { groups: [[path]] } }), []);
    assert.deepEqual(warningsOf({ scope: "all", skips: ["waitroom", "body:encoded"], match: { groups: [[path, { field: "http.header", operator: "exists", value: [], name: "X-Hook" }]] } }),
      ["all_hosts", "capacity_hole", "client_controlled", "body_off"]);
    assert.deepEqual(warningsOf({ scope: "hosts", skips: ["ratelimit", "under_attack", "body"], match: { groups: [[path]] } }), ["capacity_hole", "body_off"]);
  });
  it("read what corvus-control asks for", () => {
    const fields = [
      { field: "confirm", code: "confirm_required", message: "body_off" },
      { field: "confirm", code: "confirm_required", message: "all_hosts" },
      { field: "reason", code: "required", message: "say why" },
    ];
    assert.deepEqual(confirmRequired(fields), ["all_hosts", "body_off"]);
    assert.deepEqual(confirmRequired([]), []);
  });
});

describe("exception scope form", () => {
  it("round-trips a group", () => {
    const g = [
      { field: "http.path_normalized", operator: "under", value: ["/api"] },
      { field: "http.method", operator: "in", value: ["GET", "POST"] },
      { field: "ip.src", operator: "not_in", value: ["192.0.2.0/24", "list:3"] },
      { field: "ip.country", operator: "in", value: ["KR"] },
      { field: "http.host", operator: "in", value: ["a.example", "b.example"] },
      { field: "http.path_normalized", operator: "matches", value: ["^/v[0-9]+/"] },
      { field: "http.header", operator: "eq", value: ["s3cret"], name: "X-Hook" },
    ];
    const f = whereFromGroup(g);
    assert.equal(f.ipOp, "not_in");
    assert.deepEqual(f.lists, [3]);
    const back = groupFromWhere(f);
    const sort = (l) => [...l].sort((a, b) => (a.field + a.operator).localeCompare(b.field + b.operator));
    assert.deepEqual(sort(back), sort(g));
  });
  it("normalises typed values and leaves empty fields out", () => {
    const g = groupFromWhere({ ...blankWhere, path: " /search ", countries: "kr, jp kr", hosts: "API.example" });
    assert.deepEqual(g, [
      { field: "http.path_normalized", operator: "under", value: ["/search"] },
      { field: "ip.country", operator: "in", value: ["KR", "JP"] },
      { field: "http.host", operator: "eq", value: ["api.example"] },
    ]);
    assert.deepEqual(groupFromWhere(blankWhere), []);
  });
  it("returns null for groups the editor cannot show", () => {
    assert.equal(whereFromGroup([{ field: "http.method", operator: "in", value: ["GET"] }, { field: "http.method", operator: "in", value: ["POST"] }]), null);
    assert.equal(whereFromGroup([{ field: "http.user_agent", operator: "contains", value: ["x"] }]), null);
  });
  it("reports problems", () => {
    assert.deepEqual(whereErrors(blankWhere), { match: "required" });
    assert.deepEqual(whereErrors({ ...blankWhere, path: "api" }), { path: "path" });
    assert.deepEqual(whereErrors({ ...blankWhere, regex: "x".repeat(513) }), { regex: "tooLong" });
  });
});

describe("request log fields", () => {
  it("recognises request references", () => {
    assert.equal(isRequestId("0123456789abcdef0123456789ABCDEF"), true);
    assert.equal(isRequestId(" 0123456789abcdef0123456789abcdef "), true);
    assert.equal(isRequestId("0123456789abcdef"), false);
  });
  it("splits the exceptions field", () => {
    assert.deepEqual(excParts("aw:62>waitroom;r7>exploits:sqli+3"), {
      flags: "aw", entries: [{ src: "62", skip: "waitroom" }, { src: "r7", skip: "exploits:sqli" }], more: 3,
    });
    assert.deepEqual(excParts(":12>body:php-object"), { flags: "", entries: [{ src: "12", skip: "body:php-object" }], more: 0 });
    assert.deepEqual(excParts(undefined), { flags: "", entries: [], more: 0 });
    assert.deepEqual(excParts("X:1>y"), { flags: "", entries: [], more: 0 });
  });
});

describe("exception hits", async () => {
  const { hitState, hitSeries, countedSinceRecently } = await import("../src/lib/exceptions.ts");
  it("tells not counted from never used from used", () => {
    assert.equal(hitState({ hits_24h: null, last_hit_at: null }), "off");
    assert.equal(hitState({}), "off"); // an older corvus-control: no field, no misleading zero
    assert.equal(hitState({ hits_24h: 0, last_hit_at: null }), "none");
    assert.equal(hitState({ hits_24h: 0, last_hit_at: "2026-12-01T00:00:00Z" }), "hits");
    assert.equal(hitState({ hits_24h: 3, last_hit_at: "2026-12-21T00:00:00Z" }), "hits");
  });
  it("orders the hours of the chart and drops what is not a number", () => {
    assert.deepEqual(hitSeries(null), []);
    assert.deepEqual(hitSeries({ hours: [] }), []);
    assert.deepEqual(hitSeries({ hours: [{ t: 7200, n: 2 }, { t: 0, n: 5 }, { t: 3600, n: -1 }, { t: 10800, n: "x" }, null] }), [5, 0, 2]);
  });
  it("says when counting began inside the charted span", () => {
    const now = Date.parse("2026-12-21T12:00:00Z");
    const hours = Array.from({ length: 168 }, (_, i) => ({ t: i * 3600, n: 0 }));
    assert.equal(countedSinceRecently({ since: "2026-12-20T00:00:00Z", hours, step: 3600 }, now), true);
    assert.equal(countedSinceRecently({ since: "2026-12-01T00:00:00Z", hours, step: 3600 }, now), false);
    assert.equal(countedSinceRecently({ since: null, hours, step: 3600 }, now), false);
    assert.equal(countedSinceRecently({ since: "not a date", hours, step: 3600 }, now), false);
    assert.equal(countedSinceRecently(null, now), false);
    // no hours and no step: an hour is assumed
    assert.equal(countedSinceRecently({ since: "2026-12-21T11:30:00Z", hours: [], step: 0 }, now), true);
  });
  it("has the main labels in every language", async () => {
    for (const l of ["de", "es", "fr", "ja", "nl", "ru", "zh"]) {
      const { exceptionsStrings } = await import(`../src/locales/${l}/exceptions.ts`);
      for (const k of ["excHits", "excHitsOff", "excStale", "excLastHitLabel"]) assert.ok(exceptionsStrings[k], `${l}: ${k}`);
    }
  });
});
