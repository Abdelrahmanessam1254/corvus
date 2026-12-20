import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  SCENARIO_LIMITS, SCENARIO_MODES, exceptionLink, exceptionPrefill, fmtSpan, isCustomised, samplePath, scenarioErrors, scenarioState,
} from "../src/lib/scenarios.ts";

const ok = { threshold: 15, window_s: 30, duration_s: 900 };

describe("behaviour scenario limits", () => {
  it("mirror the limits of corvus-control", () => {
    assert.deepEqual(SCENARIO_LIMITS, { threshold: [2, 500], window_s: [10, 3600], duration_s: [60, 2592000] });
    assert.deepEqual([...SCENARIO_MODES], ["off", "simulate", "on"]);
  });
  it("accept the defaults and both ends of each range", () => {
    assert.deepEqual(scenarioErrors(ok), []);
    assert.deepEqual(scenarioErrors({ threshold: 2, window_s: 10, duration_s: 60 }), []);
    assert.deepEqual(scenarioErrors({ threshold: 500, window_s: 3600, duration_s: 2592000 }), []);
  });
  it("name each field outside its range, in form order", () => {
    assert.deepEqual(scenarioErrors({ threshold: 1, window_s: 3601, duration_s: 59 }), ["threshold", "window_s", "duration_s"]);
    assert.deepEqual(scenarioErrors({ ...ok, threshold: 501 }), ["threshold"]);
    assert.deepEqual(scenarioErrors({ ...ok, window_s: 9 }), ["window_s"]);
    assert.deepEqual(scenarioErrors({ ...ok, duration_s: 2592001 }), ["duration_s"]);
  });
  it("reject empty and fractional input", () => {
    assert.deepEqual(scenarioErrors({ ...ok, threshold: NaN }), ["threshold"]);
    assert.deepEqual(scenarioErrors({ ...ok, window_s: 30.5 }), ["window_s"]);
  });
  it("use the limits the server sent", () => {
    const lim = { threshold: [5, 10], window_s: [10, 60], duration_s: [60, 600] };
    assert.deepEqual(scenarioErrors(ok, lim), ["threshold", "duration_s"]);
  });
});

describe("behaviour scenario state", () => {
  it("acts only while automatic bans are on", () => {
    assert.equal(scenarioState("on", true), "on");
    assert.equal(scenarioState("on", false), "on_paused");
  });
  it("simulates or stays off whatever automatic bans do", () => {
    for (const ab of [true, false]) {
      assert.equal(scenarioState("simulate", ab), "simulate");
      assert.equal(scenarioState("off", ab), "off");
    }
  });
  it("tells changed numbers from the defaults", () => {
    assert.equal(isCustomised(ok, ok), false);
    assert.equal(isCustomised({ ...ok, threshold: 20 }, ok), true);
    assert.equal(isCustomised({ ...ok, window_s: 60 }, ok), true);
    assert.equal(isCustomised({ ...ok, duration_s: 60 }, ok), true);
  });
});

describe("behaviour scenario formatting", () => {
  it("shows durations in their largest whole unit", () => {
    assert.equal(fmtSpan(30), "30s");
    assert.equal(fmtSpan(90), "90s");
    assert.equal(fmtSpan(900), "15m");
    assert.equal(fmtSpan(14400), "4h");
    assert.equal(fmtSpan(86400), "1d");
    assert.equal(fmtSpan(2592000), "30d");
    assert.equal(fmtSpan(0), "0s");
  });
  it("splits sample paths into status and path", () => {
    assert.deepEqual(samplePath("404 /wp-admin/"), { status: "404", path: "/wp-admin/" });
    assert.deepEqual(samplePath("200 /a b"), { status: "200", path: "/a b" });
    assert.deepEqual(samplePath("/.env"), { status: "", path: "/.env" });
  });
});

describe("add exception from a sample", () => {
  const known = (id) => id === "scenario:http-probing";
  it("links to a filled-in exception and reads it back", () => {
    const link = exceptionLink("scenario:http-probing", "2001:db8:1:2::/64");
    assert.ok(link.startsWith("/security-exceptions?"));
    assert.deepEqual(exceptionPrefill(link.slice(link.indexOf("?")), known), { skip: "scenario:http-probing", ip: "2001:db8:1:2::/64" });
    assert.deepEqual(exceptionPrefill(exceptionLink("scenario:http-probing").split("?")[1], known), { skip: "scenario:http-probing", ip: "" });
  });
  it("ignores links without a known skip", () => {
    assert.equal(exceptionPrefill("", known), null);
    assert.equal(exceptionPrefill("?ip=203.0.113.7", known), null);
    assert.equal(exceptionPrefill("?skip=scenario:nope", known), null);
  });
});
