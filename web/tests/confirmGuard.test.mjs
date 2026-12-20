import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { confirmGuard } from "../src/lib/confirmGuard.ts";

describe("confirmGuard", () => {
  it("a close by the user cancels", () => {
    const g = confirmGuard();
    let cancelled = 0;
    g.closed(() => cancelled++);
    assert.equal(cancelled, 1);
  });

  it("the close after a confirm does not cancel, so what the confirm left behind stays", async () => {
    const g = confirmGuard();
    // a save after the console's confirmation: corvus-control asks for another class
    let asked = [];
    await g.confirm(async () => { asked = ["all_hosts"]; });
    g.closed(() => { asked = []; });
    assert.deepEqual(asked, ["all_hosts"]);
    // the next close (the user cancels the second confirmation) cancels again
    g.closed(() => { asked = []; });
    assert.deepEqual(asked, []);
  });

  it("a confirm that fails leaves the dialog open, and a later close cancels", async () => {
    const g = confirmGuard();
    let cancelled = 0;
    await assert.rejects(g.confirm(() => { throw new Error("boom"); }), /boom/);
    g.closed(() => cancelled++);
    assert.equal(cancelled, 1);
  });
});
