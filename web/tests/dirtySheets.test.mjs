import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const src = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), "utf8");

describe("dirty sheets", () => {
  const cases = [
    ["Bans.tsx", "adding", "addDirty"],
    ["ApiTokens.tsx", "form", "dirty"],
    ["Behaviour.tsx", "editing", "dirty"],
  ];

  for (const [file, form, dirty] of cases) {
    it(`${file} confirms discarding changed ${form} input`, () => {
      const page = src(`pages/${file}`);
      assert.match(page, new RegExp(`useDirty\\(${form}\\)`), "page must track whether its sheet form changed");
      assert.match(page, new RegExp(`dirty=\\{${dirty}\\}`), "sheet must receive the form's dirty state");
      assert.match(page, /<SheetCancel\s*\/>/, "Cancel must close through Sheet's dirty confirmation");
    });
  }
});
