import { describe, expect, it } from "vitest";
import { sanitizeCsv } from "../src/core/csv";
import { detect } from "../src/core/detect";

describe("performance and ReDoS immunity", () => {
  it("handles pathological ReDoS candidate inputs in under 100 ms each", () => {
    const inputs = [
      "!".repeat(100_000),
      `${"a.".repeat(50_000)}@`,
      ":".repeat(50_000),
      "4111 ".repeat(20_000),
    ];

    for (const input of inputs) {
      const start = performance.now();
      const result = detect(input);
      const elapsed = performance.now() - start;
      expect(result).toEqual([]);
      expect(elapsed).toBeLessThan(100);
    }
  });

  it("processes a 5 MB pathological input in linear time", () => {
    const fiveMb = "a.".repeat(1_000_000) + "@" + ":".repeat(1_000_000) + "4111 ".repeat(400_000);
    expect(fiveMb.length).toBeGreaterThan(5_000_000);

    const start = performance.now();
    const matches = detect(fiveMb);
    const elapsed = performance.now() - start;

    expect(matches).toEqual([]);
    expect(elapsed).toBeLessThan(500);
  });

  it("sanitizes a 1.5 MB CSV (10,000 rows) in pseudonym mode in under 500 ms", () => {
    const header = "id,name,email,phone,aadhaar,pan,ip,card,note";
    const row =
      '1001,"Priya Nair",Priya.Nair@Example.com,+91 98765 43210,2345 6789 0124,ABCPE1234F,192.168.4.27,4111 1111 1111 1111,"Account verified and active in region ap-south-1"';
    const lines = [header];
    for (let i = 0; i < 10_000; i++) {
      lines.push(row);
    }
    const csv = lines.join("\n");
    expect(csv.length).toBeGreaterThan(1_500_000);

    const start = performance.now();
    const result = sanitizeCsv(csv, "pseudo");
    const elapsed = performance.now() - start;

    expect(result.counts.email).toBe(10_000);
    expect(elapsed).toBeLessThan(500);
  });
});
