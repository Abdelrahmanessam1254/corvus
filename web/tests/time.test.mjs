import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { daysUntil, fmtClock, fmtDateTime, relTime } from "../src/lib/time.ts";

const now = Date.parse("2026-01-01T00:00:00Z");
const at = (ms) => new Date(now + ms).toISOString();
const SEC = 1000;
const MIN = 60 * SEC;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

describe("relTime", () => {
  it("returns a dash for missing input", () => {
    assert.equal(relTime(undefined, "en-US", now), "–");
    assert.equal(relTime("", "en-US", now), "–");
  });

  it("shows now for ten seconds in either direction", () => {
    assert.equal(relTime(at(-10 * SEC), "en-US", now), "now");
    assert.equal(relTime(at(10 * SEC), "en-US", now), "now");
  });

  it("switches units exactly at each boundary", () => {
    assert.equal(relTime(at(-44 * SEC), "en-US", now), "now");
    assert.equal(relTime(at(-45 * SEC), "en-US", now), "1 minute ago");
    assert.equal(relTime(at(-59 * MIN), "en-US", now), "59 minutes ago");
    assert.equal(relTime(at(-60 * MIN), "en-US", now), "1 hour ago");
    assert.equal(relTime(at(-23 * HOUR), "en-US", now), "23 hours ago");
    assert.equal(relTime(at(-24 * HOUR), "en-US", now), "yesterday");
    assert.equal(relTime(at(-29 * DAY), "en-US", now), "29 days ago");
    const plain = at(-30 * DAY);
    assert.equal(relTime(plain, "en-US", now), new Date(plain).toLocaleDateString("en-US"));
  });

  it("promotes rounded minutes and hours to the next unit", () => {
    assert.equal(relTime(at(-(59 * MIN + 29 * SEC)), "en-US", now), "59 minutes ago");
    assert.equal(relTime(at(-(59 * MIN + 30 * SEC)), "en-US", now), "1 hour ago");
    assert.equal(relTime(at(-(59 * MIN + 59 * SEC)), "en-US", now), "1 hour ago");
    assert.equal(relTime(at(-(23 * HOUR + 29 * MIN)), "en-US", now), "23 hours ago");
    assert.equal(relTime(at(-(23 * HOUR + 30 * MIN)), "en-US", now), "yesterday");
  });

  it("applies the same boundaries to future times", () => {
    assert.equal(relTime(at(44 * SEC), "en-US", now), "now");
    assert.equal(relTime(at(45 * SEC), "en-US", now), "in 1 minute");
    assert.equal(relTime(at(59 * MIN), "en-US", now), "in 59 minutes");
    assert.equal(relTime(at(59 * MIN + 29 * SEC), "en-US", now), "in 59 minutes");
    assert.equal(relTime(at(59 * MIN + 30 * SEC), "en-US", now), "in 1 hour");
    assert.equal(relTime(at(59 * MIN + 59 * SEC), "en-US", now), "in 1 hour");
    assert.equal(relTime(at(60 * MIN), "en-US", now), "in 1 hour");
    assert.equal(relTime(at(23 * HOUR), "en-US", now), "in 23 hours");
    assert.equal(relTime(at(23 * HOUR + 29 * MIN), "en-US", now), "in 23 hours");
    assert.equal(relTime(at(23 * HOUR + 30 * MIN), "en-US", now), "tomorrow");
    assert.equal(relTime(at(24 * HOUR), "en-US", now), "tomorrow");
  });

  it("returns a dash for unparseable input", () => {
    assert.equal(relTime("not-a-date", "en-US", now), "–");
  });

  it("follows the locale", () => {
    assert.equal(relTime(at(-5 * MIN), "ko-KR", now), "5분 전");
  });
});

describe("daysUntil", () => {
  it("returns null for missing or invalid input", () => {
    assert.equal(daysUntil(undefined, now), null);
    assert.equal(daysUntil("", now), null);
    assert.equal(daysUntil("not a date", now), null);
  });

  it("counts whole days, rounding down", () => {
    assert.equal(daysUntil(at(1 * DAY), now), 1);
    assert.equal(daysUntil(at(1.5 * DAY), now), 1);
    assert.equal(daysUntil(at(-1 * HOUR), now), -1);
  });
});

describe("fmtClock", () => {
  // Built with the local-time constructor, so the result does not depend on the machine's time zone.
  const local = (h, m, s) => new Date(2026, 0, 2, h, m, s).getTime();

  it("pads hours, minutes and seconds to two digits", () => {
    assert.equal(fmtClock(local(3, 4, 5)), "03:04:05");
  });

  it("leaves out the seconds when asked", () => {
    assert.equal(fmtClock(local(3, 4, 5), false), "03:04");
  });

  it("uses the 24-hour clock at both ends of the day", () => {
    assert.equal(fmtClock(local(0, 0, 0)), "00:00:00");
    assert.equal(fmtClock(local(23, 59, 59)), "23:59:59");
    assert.equal(fmtClock(local(13, 3, 0), false), "13:03");
  });
});

describe("fmtDateTime", () => {
  it("returns a dash for missing or unparseable input", () => {
    assert.equal(fmtDateTime(undefined, "en-US"), "–");
    assert.equal(fmtDateTime("", "en-US"), "–");
    assert.equal(fmtDateTime("nope", "en-US"), "–");
    assert.equal(fmtDateTime(Number.NaN, "en-US"), "–");
  });

  it("formats an ISO string and the same instant in milliseconds alike", () => {
    const iso = "2026-03-04T05:06:07Z";
    const out = fmtDateTime(iso, "en-US");
    assert.notEqual(out, "–");
    assert.equal(fmtDateTime(Date.parse(iso), "en-US"), out);
    assert.equal(out, new Date(iso).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "medium" }));
  });
});
