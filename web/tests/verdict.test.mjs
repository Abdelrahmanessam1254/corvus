import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { parseWhy, verdictOf } from "../src/lib/verdict.ts";

const line = (o = {}) => ({ ts: 1, host: "a.example", method: "GET", path: "/search", status: 403, rt_ms: 0, bytes: 0, ip: "192.0.2.1", rid: "0123456789abcdef0123456789abcdef", ...o });

describe("parseWhy", () => {
  it("reads the shapes the gateway writes", () => {
    assert.deepEqual(parseWhy("exploits:sqli"), ["exploits:sqli", ""]);
    assert.deepEqual(parseWhy("body:log4shell@header"), ["body:log4shell", "header"]);
    assert.deepEqual(parseWhy("challenge@rule:12"), ["challenge", "rule:12"]);
    assert.deepEqual(parseWhy("under_attack@retry"), ["under_attack", "retry"]);
    assert.equal(parseWhy(""), null);
    assert.equal(parseWhy(undefined), null);
  });
  it("refuses anything else", () => {
    for (const w of ["<script>", "exploits:SQLI", "a b", "x@y@z", "challenge@rule:abc", "x".repeat(40), "exploits:" + "a".repeat(65), "rule:1\n"]) {
      assert.equal(parseWhy(w), null, w);
    }
  });
});

describe("verdictOf", () => {
  const cases = [
    [{ why: "ban" }, "ban", false],
    [{ why: "rule:7" }, "rule", false],
    [{ why: "challenge@rule:7" }, "challengeRule", false],
    [{ why: "challenge@under_attack" }, "underAttack", false],
    [{ why: "under_attack@retry" }, "retry", false],
    [{ why: "bot" }, "bot", false],
    [{ why: "challenge@bot" }, "botChallenge", false],
    [{ why: "exploits:sqli" }, "exploit", true],
    [{ why: "exploits:sqli@decoded" }, "exploit", true],
    [{ why: "exploits:nope" }, "exploit", false],
    [{ why: "body:log4shell@body" }, "signature", true],
    [{ why: "body:log4shell@header" }, "signature", true],
    [{ why: "body:encoded" }, "uninspected", true],
    [{ why: "body:too_large" }, "tooLarge", true],
    [{ why: "body:multipart-anomaly" }, "evasion", false],
    [{ why: "login" }, "login", false],
    [{ why: "budget" }, "budget", false],
    [{ why: "<b>" }, "unknown", false],
    [{ why: "whatever:thing" }, "unknown", false],
  ];
  for (const [o, kind, sug] of cases) {
    it(`${o.why} → ${kind}`, () => {
      const v = verdictOf(line(o));
      assert.equal(v.kind, kind);
      assert.equal(v.suggestable, sug);
    });
  }
  it("keeps the rule and where", () => {
    assert.equal(verdictOf(line({ why: "rule:7" })).rule, "7");
    assert.equal(verdictOf(line({ why: "challenge@rule:9" })).rule, "9");
    const v = verdictOf(line({ why: "body:log4shell@header" }));
    assert.equal(v.detection, "body:log4shell");
    assert.equal(v.where, "header");
  });
  it("never suggests for / or without a reference", () => {
    assert.equal(verdictOf(line({ why: "exploits:sqli", path: "/" })).suggestable, false);
    assert.equal(verdictOf(line({ why: "exploits:sqli", rid: undefined })).suggestable, false);
    // a path cut when it was logged (200 bytes) is not the request's path
    assert.equal(verdictOf(line({ why: "exploits:sqli", path: "/" + "a".repeat(199) })).suggestable, false);
    assert.equal(verdictOf(line({ why: "exploits:sqli", path: "/" + "a".repeat(198) })).suggestable, true);
    assert.equal(verdictOf(line({ why: "exploits:sqli", path: "/" + "ü".repeat(100) })).suggestable, false);
  });
  it("reads an empty why of a 1.12.0 record as no refusal by Corvus", () => {
    const v = verdictOf(line({ why: "-", exploit: "sqli", status: 403 }));
    assert.equal(v.kind, "backend");
    assert.equal(v.suggestable, false);
    assert.equal(verdictOf(line({ why: "-", exploit: "sqli", status: 200 })).kind, "passed");
    // before 1.12.0 (no why): the 403 is put down to the attack pattern
    assert.equal(verdictOf(line({ exploit: "sqli", status: 403 })).kind, "exploit");
  });
  it("explains records written before 1.12.0 from their other fields", () => {
    const legacy = [
      [{ ban: "b" }, "ban"],
      [{ sec_rule: "7:block" }, "rule"],
      [{ sec_rule: "7:challenge", status: 200 }, "challengeRule"],
      [{ sec_rule: "bot:block" }, "bot"],
      [{ sec_rule: "ua:challenge" }, "underAttack"],
      [{ exploit: "sqli" }, "exploit"],
      [{ exploit: "exempt:sqli", status: 200 }, "passed"],
      [{ body: "log4shell:block" }, "signature"],
      [{ body: "header:log4shell:block" }, "signature"],
      [{ body: "too-large:block", status: 413 }, "tooLarge"],
      [{ body: "log4shell:log", status: 200 }, "passed"],
      [{ sec_rule: "login:required", status: 302 }, "login"],
      [{ rl: "REJECTED", status: 429 }, "ratelimit"],
      [{ wr: "queue", status: 200 }, "waitroom"],
      [{ status: 502 }, "backend"],
      [{ status: 200 }, "passed"],
      [{ status: 200, exc: "a:3>exploits:sqli" }, "excepted"],
    ];
    for (const [o, kind] of legacy) assert.equal(verdictOf(line(o)).kind, kind, JSON.stringify(o));
    assert.equal(verdictOf(line({ body: "header:log4shell:block" })).where, "header");
    assert.equal(verdictOf(line({ exploit: "sqli" })).detection, "exploits:sqli");
  });
});
