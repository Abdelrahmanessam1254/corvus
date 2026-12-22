import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const page = readFileSync(new URL("../src/pages/Waitrooms.tsx", import.meta.url), "utf8");
const validate = readFileSync(new URL("../../control/internal/validate/validate.go", import.meta.url), "utf8").replace(/(\d)_(?=\d)/g, "$1");

// Same ranges as validate.Waitroom on the server.
const limits = {
  capacity: [1, 10_000_000],
  admit_rate: [0, 100_000],
  active_ttl: [10, 86_400],
  refresh: [1, 3_600],
  grant_ttl: [5, 3_600],
  queue_ttl: [10, 86_400],
  max_queue: [0, 5_000_000],
  max_new_per_ip: [0, 100_000],
};

describe("Waitrooms form limits", () => {
  for (const [field, [lo, hi]] of Object.entries(limits)) {
    it(`${field} accepts ${lo} to ${hi}`, () => {
      const input = new RegExp(`<NumberInput id=\\{id\\} min=\\{${lo}\\} max=\\{${hi}\\} value=\\{f\\.${field}\\b`);
      assert.match(page, input);
      const server = new RegExp(`rng\\("${field}", [\\w.]+, ${lo}, ${hi}\\)`);
      assert.match(validate, server, "server range changed, update the form");
    });
  }

  it("caps the name at 32 characters", () => {
    assert.match(page, /<Input id=\{id\} className="font-mono" maxLength=\{32\}/);
  });
});
