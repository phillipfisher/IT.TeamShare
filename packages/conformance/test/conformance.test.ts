import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildFixtures } from "../src/generate.js";
import {
  referenceImplementation,
  runConformance,
  type Fixtures,
  type Implementation,
} from "../src/index.js";

const committed = JSON.parse(
  readFileSync(fileURLToPath(new URL("../fixtures/v1.json", import.meta.url)), "utf8"),
) as Fixtures;

describe("conformance harness", () => {
  it("reference implementation passes the committed protocol fixtures", () => {
    const results = runConformance(committed, referenceImplementation);
    const failures = results.filter((r) => !r.pass);
    expect(failures).toEqual([]);
    expect(results.length).toBeGreaterThanOrEqual(25);
  });

  it("committed fixtures are reproducible from deterministic seeds (signatures are deterministic)", () => {
    expect(JSON.parse(JSON.stringify(buildFixtures()))).toEqual(committed);
  });

  it("the harness catches a non-conformant implementation", () => {
    const broken: Implementation = {
      ...referenceImplementation,
      verifySigned: () => true,
      replay: (_r, _n, _d, steps) => steps.map(() => "ok"),
    };
    expect(runConformance(committed, broken).some((r) => !r.pass)).toBe(true);
  });
});
