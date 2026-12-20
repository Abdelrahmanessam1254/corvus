import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { http3Notice } from "../src/lib/http3.ts";
import { koHttp3 } from "../src/locales/http3.i18n.ts";
import { http3Strings as en } from "../src/locales/en/http3.ts";
import { http3Strings as de } from "../src/locales/de/http3.ts";
import { http3Strings as es } from "../src/locales/es/http3.ts";
import { http3Strings as fr } from "../src/locales/fr/http3.ts";
import { http3Strings as ja } from "../src/locales/ja/http3.ts";
import { http3Strings as nl } from "../src/locales/nl/http3.ts";
import { http3Strings as ru } from "../src/locales/ru/http3.ts";
import { http3Strings as zh } from "../src/locales/zh/http3.ts";

describe("http3Notice", () => {
  it("warns only when the host has HTTP/3 on and the gateway has it off", () => {
    assert.equal(http3Notice(true, { http3: { enabled: false, port: 443 } }), "http3Off");
    assert.equal(http3Notice(true, { http3: { enabled: true, port: 443 } }), null);
    assert.equal(http3Notice(false, { http3: { enabled: false, port: 443 } }), null);
    assert.equal(http3Notice(undefined, { http3: { enabled: false, port: 443 } }), null);
  });
  it("says nothing when the gateway's setting is unknown (older backend, no permission)", () => {
    assert.equal(http3Notice(true, undefined), null);
    assert.equal(http3Notice(true, null), null);
    assert.equal(http3Notice(true, {}), null);
  });
});

describe("HTTP/3 strings", () => {
  it("every language has every key, translated, and names the kill switch", () => {
    const keys = Object.keys(koHttp3).sort();
    for (const [lang, strings] of Object.entries({ en, de, es, fr, ja, nl, ru, zh })) {
      assert.deepEqual(Object.keys(strings).sort(), keys, lang);
      for (const k of keys) assert.ok(strings[k].trim().length > 0, `${lang}.${k}`);
      assert.ok(strings.http3Off.includes("CORVUS_HTTP3=off"), lang);
      assert.ok(strings.http3Desc.includes("443"), lang);
      if (lang !== "en") assert.notEqual(strings.http3Desc, en.http3Desc, `${lang} is not translated`);
    }
  });
});
