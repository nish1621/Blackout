import { describe, expect, it } from "vitest";
import type { PiiType } from "../src/core/types";

describe("phase 1 workspace setup", () => {
  it("supports core type definitions", () => {
    const types: PiiType[] = ["email", "card", "aadhaar", "pan", "ip", "phone"];
    expect(types).toHaveLength(6);
  });
});
