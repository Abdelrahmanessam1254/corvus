import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const src = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), "utf8");

describe("Import from NPM per-row warnings", () => {
  it("declares warnings on every preview row type", () => {
    const api = src("api.ts");
    const preview = api.slice(api.indexOf("NpmPreview"), api.indexOf("MfaSetup"));
    for (const row of ["proxy_hosts", "redirection_hosts", "streams", "certificates"]) {
      const line = preview.split("\n").find((l) => l.trim().startsWith(`${row}`));
      assert.ok(line?.includes("warnings?: string[]"),
        `${row} rows must carry warnings`);
    }
  });

  it("renders a warning badge with the messages for each row kind", () => {
    const page = src("pages/ImportNpm.tsx");
    assert.match(page, /function RowWarnings\(\{ warnings \}/, "no RowWarnings component");
    assert.match(page, /Tip label=\{.*warnings/, "warnings not shown in a tooltip");
    for (const res of ["h.warnings", "c.warnings"]) {
      assert.match(page, new RegExp(`<RowWarnings warnings=\\{${res}\\}`),
        `${res} not rendered`);
    }
    assert.equal((page.match(/<RowWarnings warnings=\{h\.warnings\}/g) || []).length, 3,
      "proxy, redirection and stream rows must all show warnings");
    // The certificate badge must sit inside the name cell, not as a stray
    // child of <tr> (which React rejects as invalid DOM nesting).
    assert.match(page, /<Td>[^\n]*<RowWarnings warnings=\{c\.warnings\} \/><\/Td>/,
      "certificate warning badge must be inside a <Td>");
    assert.doesNotMatch(page, /<\/Td> <RowWarnings/,
      "no stray text node or badge after a closing cell");
  });
});
