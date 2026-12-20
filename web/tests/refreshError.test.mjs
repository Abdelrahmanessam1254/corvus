import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const src = (rel) => readFileSync(new URL(`../src/${rel}`, import.meta.url), "utf8");

// Each polling list that keeps stale data on a failed reload must show the
// RefreshError warning, like Streams and the Dashboard already do.
const pages = [
  ["Bans", "bans"],
  ["Certificates", "list"],
  ["IpLists", "list"],
  ["RateLimits", "list"],
  ["Users", "list"],
  ["ApiTokens", "list"],
  ["SigninUsers", "users"],
  ["SigninUsers", "groups"],
  ["Waitrooms", "rooms"],
  ["Behaviour", "res"],
];

describe("RefreshError on polling lists", () => {
  for (const [page, resource] of pages) {
    it(`${page} shows RefreshError for ${resource}`, () => {
      const code = src(`pages/${page}.tsx`);
      assert.match(code, /import \{[^}]*RefreshError[^}]*\} from "\.\.\/components\/common"/,
        `${page}: RefreshError is not imported`);
      assert.match(code, new RegExp(`<RefreshError res=\\{${resource}\\}`),
        `${page}: RefreshError for ${resource} is not rendered`);
    });
  }
});
