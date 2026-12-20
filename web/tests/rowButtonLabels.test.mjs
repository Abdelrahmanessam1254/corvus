import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const bans = readFileSync(new URL("../src/pages/Bans.tsx", import.meta.url), "utf8");
const deployments = readFileSync(new URL("../src/pages/Deployments.tsx", import.meta.url), "utf8");
const retention = readFileSync(new URL("../src/pages/Retention.tsx", import.meta.url), "utf8");

describe("row action labels", () => {
  it("includes each ban IP and hides its icons", () => {
    assert.match(bans, /<Lock className="[^"]*" aria-hidden \/>\{t\("makePermanent"\)\}<span className="sr-only">: \{b\.ip\}<\/span>/);
    assert.match(bans, /<ShieldOff className="[^"]*" aria-hidden \/>\{t\("unban"\)\}<span className="sr-only">: \{b\.ip\}<\/span>/);
  });

  it("includes each deployment version and hides its icons", () => {
    for (const [icon, label] of [["XCircle", "viewFailure"], ["FileCode2", "viewFiles"], ["RotateCcw", "rollback"]]) {
      assert.match(deployments, new RegExp(`<${icon} className="[^"]*" aria-hidden \\/>\\{t\\("${label}"\\)\\}<span className="sr-only">: \\{t\\("versionN", \\{ n: v\\.id \\}\\)\\}<\\/span>`));
    }
  });

  it("includes each archive filename and hides its icons", () => {
    assert.match(retention, /<Download className="[^"]*" aria-hidden \/>\{t\("download"\)\}<span className="sr-only">: \{f\.name\}<\/span>/);
    assert.match(retention, /<Download className="[^"]*" aria-hidden \/>\{t\("combinedFormat"\)\}<span className="sr-only">: \{f\.name\}<\/span>/);
  });
});
