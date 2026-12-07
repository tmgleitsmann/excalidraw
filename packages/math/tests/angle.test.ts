import { normalizeRadians } from "../src/angle";

import type { Radians } from "../src/types";

describe("normalizeRadians", () => {
  it("normalizes full turns in either direction to zero", () => {
    for (const turns of [-2, -1, 0, 1, 2]) {
      expect(normalizeRadians((turns * 2 * Math.PI) as Radians)).toBe(0);
    }
  });
});
