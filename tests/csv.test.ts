import { describe, expect, it } from "vitest";
import { neutralizeFormula, parseCsv, sanitizeCsv, serializeCsv } from "../src/core/csv";

describe("RFC 4180 CSV parsing, sanitization, and formula neutralization", () => {
  it("parses quoted fields, escaped quotes, embedded commas, and embedded newlines", () => {
    const raw = 'name,notes,email\r\n"Nair, ""Priya""","Line 1\nLine 2",priya@example.com\r\n';
    const rows = parseCsv(raw);
    expect(rows).toEqual([
      ["name", "notes", "email"],
      ['Nair, "Priya"', "Line 1\nLine 2", "priya@example.com"],
    ]);

    const roundTrip = parseCsv(serializeCsv(rows, { neutralize: false }));
    expect(roundTrip).toEqual(rows);
  });

  it("preserves trailing empty cells", () => {
    expect(parseCsv("a,b,\n1,2,3")).toEqual([
      ["a", "b", ""],
      ["1", "2", "3"],
    ]);
    expect(parseCsv("a,b,")).toEqual([["a", "b", ""]]);
  });

  it("isolates detection strictly per cell", () => {
    // Digits across cell boundary must never combine into a card or Aadhaar.
    const csv = "col1,col2\n41111111,11111111\n234567,890124\n";
    const res = sanitizeCsv(csv, "full");
    expect(res.matches).toEqual([]);
    expect(res.sanitized).toBe(csv);
  });

  it("maintains consistent pseudonyms across rows and columns", () => {
    const csv = [
      "primary,secondary,ip",
      "Priya.Nair@Example.com,ops@corp.io,192.168.1.10",
      "ops@corp.io,priya.nair@example.com,192.168.1.10",
    ].join("\n");

    const res = sanitizeCsv(csv, "pseudo");
    const parsed = parseCsv(res.sanitized);
    expect(parsed).toEqual([
      ["primary", "secondary", "ip"],
      ["EMAIL_01", "EMAIL_02", "IP_ADDRESS_01"],
      ["EMAIL_02", "EMAIL_01", "IP_ADDRESS_01"],
    ]);
  });

  it("neutralizes spreadsheet formula injection prefixes before quoting", () => {
    expect(neutralizeFormula("=cmd|' /C calc'!A0")).toBe("'=cmd|' /C calc'!A0");
    expect(neutralizeFormula("+91 98765 43210")).toBe("'+91 98765 43210");
    expect(neutralizeFormula("-1+1")).toBe("'-1+1");
    expect(neutralizeFormula("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)");
    expect(neutralizeFormula("\tcmd")).toBe("'\tcmd");
    expect(neutralizeFormula("\rcmd")).toBe("'\rcmd");
    expect(neutralizeFormula("safe")).toBe("safe");

    const csv = "phone,formula\n+91 98765 43210,\"=cmd|' /C calc'!A0\"\n";
    const partialRes = sanitizeCsv(csv, "partial");
    expect(parseCsv(partialRes.sanitized)).toEqual([
      ["phone", "formula"],
      ["'+XX XXXXX X3210", "'=cmd|' /C calc'!A0"],
    ]);
  });
});
