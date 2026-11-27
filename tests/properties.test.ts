import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { parseCsv, sanitizeCsv, serializeCsv } from "../src/core/csv";
import { detect } from "../src/core/detect";
import { processDocument } from "../src/core/pipeline";
import { normalizeEntity } from "../src/core/redact";
import { luhn, verhoeff } from "../src/core/validators";
import { generateLuhnNumber, generateVerhoeffNumber } from "./utils/generators";

const piiSnippetArb = fc.oneof(
  fc.constant("Priya.Nair@Example.com"),
  fc.constant("ops@corp.io"),
  fc.constant("4111 1111 1111 1111"),
  fc.constant("2345 6789 0124"),
  fc.constant("ABCPE1234F"),
  fc.constant("192.168.4.27"),
  fc.constant("2001:db8:85a3::8a2e:370:7334"),
  fc.constant("+91 98765 43210"),
);

describe("property-based invariants", () => {
  it("produces sorted, non-overlapping matches inside text bounds", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (text) => {
        const matches = detect(text);
        for (let i = 0; i < matches.length; i++) {
          const cur = matches[i]!;
          expect(cur.start).toBeGreaterThanOrEqual(0);
          expect(cur.end).toBeLessThanOrEqual(text.length);
          expect(cur.start).toBeLessThan(cur.end);
          expect(text.slice(cur.start, cur.end)).toBe(cur.text);
          if (i > 0) {
            const prev = matches[i - 1]!;
            expect(prev.end).toBeLessThanOrEqual(cur.start);
          }
        }
      }),
    );
  });

  it("leaks zero PII and is idempotent in full redaction mode", () => {
    const docArb = fc
      .array(
        fc.oneof(
          piiSnippetArb,
          fc.stringOf(fc.constantFrom(" ", "\n", "ok", "test"), { maxLength: 10 }),
        ),
        {
          minLength: 1,
          maxLength: 20,
        },
      )
      .map((parts) => parts.join(" | "));

    fc.assert(
      fc.property(docArb, (doc) => {
        const first = processDocument({ text: doc, format: "txt", mode: "full" });
        expect(detect(first.sanitized)).toEqual([]);

        const second = processDocument({
          text: first.sanitized,
          format: "txt",
          mode: "full",
        });
        expect(second.sanitized).toBe(first.sanitized);
      }),
    );
  });

  it("maintains bijection between normalized entities and pseudonym labels", () => {
    const docArb = fc
      .array(piiSnippetArb, { minLength: 1, maxLength: 15 })
      .map((xs) => xs.join(" ; "));

    fc.assert(
      fc.property(docArb, (doc) => {
        const res = processDocument({ text: doc, format: "txt", mode: "pseudo" });
        const labelToKey = new Map<string, string>();
        const keyToLabel = new Map<string, string>();

        for (const entry of res.pseudoMap) {
          const normalized = `${entry.type}|${normalizeEntity(entry.type, entry.sample)}`;
          expect(entry.key).toBe(normalized);
          if (labelToKey.has(entry.label)) {
            expect(labelToKey.get(entry.label)).toBe(entry.key);
          }
          if (keyToLabel.has(entry.key)) {
            expect(keyToLabel.get(entry.key)).toBe(entry.label);
          }
          labelToKey.set(entry.label, entry.key);
          keyToLabel.set(entry.key, entry.label);
        }
      }),
    );
  });

  it("catches every single-digit mutation and adjacent unequal transposition in Luhn and Verhoeff", () => {
    const aadhaarPayloadArb = fc
      .tuple(
        fc.integer({ min: 2, max: 9 }),
        fc.array(fc.integer({ min: 0, max: 9 }), { minLength: 10, maxLength: 10 }),
      )
      .map(([first, rest]) => `${first}${rest.join("")}`)
      .filter((payload) => !/^(\d)\1+$/.test(payload));

    fc.assert(
      fc.property(
        aadhaarPayloadArb,
        fc.integer({ min: 0, max: 11 }),
        fc.integer({ min: 1, max: 9 }),
        (payload, pos, delta) => {
          const valid = generateVerhoeffNumber(payload);
          expect(verhoeff(valid)).toBe(true);

          // Single-digit mutation
          const chars = Array.from(valid);
          chars[pos] = String((Number(chars[pos]) + delta) % 10);
          expect(verhoeff(chars.join(""))).toBe(false);

          // Adjacent unequal transposition
          const swapIdx = pos === 11 ? 10 : pos;
          if (valid[swapIdx] !== valid[swapIdx + 1]) {
            const swapped = Array.from(valid);
            const tmp = swapped[swapIdx]!;
            swapped[swapIdx] = swapped[swapIdx + 1]!;
            swapped[swapIdx + 1] = tmp;
            expect(verhoeff(swapped.join(""))).toBe(false);
          }
        },
      ),
    );

    const cardPayloadArb = fc
      .array(fc.integer({ min: 0, max: 9 }), { minLength: 15, maxLength: 15 })
      .map((digits) => `4${digits.slice(1).join("")}`)
      .filter((payload) => !/^(\d)\1+$/.test(payload));

    fc.assert(
      fc.property(
        cardPayloadArb,
        fc.integer({ min: 0, max: 15 }),
        fc.integer({ min: 1, max: 9 }),
        (payload, pos, delta) => {
          const valid = generateLuhnNumber(payload);
          expect(luhn(valid)).toBe(true);

          const chars = Array.from(valid);
          chars[pos] = String((Number(chars[pos]) + delta) % 10);
          expect(luhn(chars.join(""))).toBe(false);
        },
      ),
    );
  });

  it("preserves CSV row and column dimensions across sanitization", () => {
    const safeCellArb = fc.oneof(
      piiSnippetArb,
      fc.stringOf(fc.constantFrom("a", "b", " ", ",", "\n", '"'), { maxLength: 12 }),
    );
    const tableArb = fc.array(fc.array(safeCellArb, { minLength: 1, maxLength: 5 }), {
      minLength: 1,
      maxLength: 10,
    });

    fc.assert(
      fc.property(tableArb, (rows) => {
        const rawCsv = serializeCsv(rows, { neutralize: false });
        const expectedShape = parseCsv(rawCsv).map((r) => r.length);
        const sanitized = sanitizeCsv(rawCsv, "pseudo").sanitized;
        const actualShape = parseCsv(sanitized).map((r) => r.length);
        expect(actualShape).toEqual(expectedShape);
      }),
    );
  });
});
