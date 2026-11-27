import { describe, expect, it } from "vitest";
import { detect, resolveOverlaps } from "../src/core/detect";
import { processDocument } from "../src/core/pipeline";
import { partialMask } from "../src/core/redact";
import { SAMPLE_TEXT } from "../src/core/sample";
import { generateVerhoeffNumber } from "./utils/generators";

describe("detection and overlap resolution", () => {
  it("prioritizes email > card > aadhaar = pan > ip > phone", () => {
    const emailWithDigits = "9876543210@example.com";
    const matches = detect(emailWithDigits);
    expect(matches).toHaveLength(1);
    expect(matches[0]?.type).toBe("email");
    expect(matches[0]?.text).toBe(emailWithDigits);
  });

  it("breaks equal-priority ties by longest span", () => {
    const resolved = resolveOverlaps([
      { type: "ip", start: 0, end: 10, text: "10.0.0.100" },
      { type: "ip", start: 0, end: 15, text: "::ffff:10.0.0.1" },
    ]);
    expect(resolved).toHaveLength(1);
    expect(resolved[0]?.text).toBe("::ffff:10.0.0.1");
  });

  it("never misclassifies +91 + 10-digit Indian phone as Aadhaar even if Verhoeff-valid", () => {
    let candidate = "";
    for (let d = 0; d <= 9; d++) {
      const full = generateVerhoeffNumber(`9198765432${d}`);
      if (full.length === 12) {
        candidate = `+${full}`;
        break;
      }
    }
    expect(candidate.startsWith("+91")).toBe(true);
    const matches = detect(`Call ${candidate} today`);
    expect(matches).toHaveLength(1);
    expect(matches[0]?.type).toBe("phone");
    expect(matches[0]?.text).toBe(candidate);
  });

  it("rejects card failing Luhn, Aadhaar failing Verhoeff, and invalid IPv4 traps", () => {
    expect(detect("4111 1111 1111 1112")).toEqual([]);
    expect(detect("2345 6789 0123")).toEqual([]);
    expect(detect("999.300.1.1")).toEqual([]);
  });

  it("rejects order IDs, 10-digit numbers starting with 1, version strings, and clock times", () => {
    expect(detect("ORD-2024-1234567")).toEqual([]);
    expect(detect("1234567890")).toEqual([]);
    expect(detect("build 2.14.0 on Node 20.11 and v1.2.3.4")).toEqual([]);
    expect(detect("10:30:15")).toEqual([]);
  });

  it("rejects decimals, foo+91 prefixes, lowercase PAN lookalikes, and Aadhaar adjacent digit blocks", () => {
    expect(detect("9876543210.55")).toEqual([]);
    expect(detect("foo+919876543210")).toEqual([]);
    expect(detect("build1234x patch2024a")).toEqual([]);
    expect(detect("2345 6789 0124 99")).toEqual([]);
  });

  it("detects expected matches and preserves traps in SAMPLE_TEXT", () => {
    const result = processDocument({
      text: SAMPLE_TEXT,
      format: "txt",
      mode: "full",
    });

    expect(result.counts).toEqual({
      email: 3,
      card: 1,
      aadhaar: 1,
      pan: 1,
      ip: 2,
      phone: 2,
    });
    expect(result.sanitized).not.toContain("Priya.Nair@Example.com");
    expect(result.sanitized).not.toContain("2345 6789 0124");
    expect(result.sanitized).toContain("4111 1111 1111 1112");
    expect(result.sanitized).toContain("2345 6789 0123");
    expect(result.sanitized).toContain("999.300.1.1");
    expect(result.sanitized).toContain("ORD-2024-1234567");
    expect(result.sanitized).toContain("1234567890");
    expect(result.sanitized).toContain("build 2.14.0 on Node 20.11");
  });

  it("handles Amex, Diners, compact cards, and parenthesized sentence context", () => {
    const text = "Amex (3782 822463 10005), Diners 3056-930902-5904, call (+91 98765 43210).";
    const matches = detect(text);
    expect(matches.map((m) => m.type)).toEqual(["card", "card", "phone"]);
    expect(matches[2]?.text).toBe("+91 98765 43210");
  });

  it("trims trailing sentence punctuation on emails and IPv6 addresses", () => {
    const matches = detect("Reach ops@corp.io. Or ::1.");
    expect(matches.map((m) => m.text)).toEqual(["ops@corp.io", "::1"]);
  });
});

describe("redaction modes and keep toggles", () => {
  it("replaces matches with [REDACTED] in full mode", () => {
    const res = processDocument({ text: "PAN ABCPE1234F", format: "txt", mode: "full" });
    expect(res.sanitized).toBe("PAN [REDACTED]");
  });

  it("masks single-char and multi-char email locals without leaking local char", () => {
    expect(partialMask({ type: "email", text: "a@example.com" })).toBe("*@example.com");
    expect(partialMask({ type: "email", text: "priya.nair@example.com" })).toBe("p***@example.com");
  });

  it("masks IPv4 and IPv6 addresses according to spec", () => {
    expect(partialMask({ type: "ip", text: "192.168.4.27" })).toBe("XXX.XXX.XXX.27");
    expect(partialMask({ type: "ip", text: "::1" })).toBe("::X");
    expect(partialMask({ type: "ip", text: "2001:db8::" })).toBe("XXXX:db8::");
    expect(partialMask({ type: "ip", text: "2001:db8:85a3::8a2e:370:7334" })).toBe(
      "XXXX:XXX:XXXX::XXXX:XXX:7334",
    );
    expect(partialMask({ type: "ip", text: "::ffff:192.0.2.128" })).toBe("::XXXX:XXX.XXX.XXX.128");
  });

  it("masks cards, Aadhaar, PAN, and phones keeping last 4 alphanumeric characters", () => {
    expect(partialMask({ type: "card", text: "4111 1111 1111 1111" })).toBe("XXXX XXXX XXXX 1111");
    expect(partialMask({ type: "aadhaar", text: "2345 6789 0124" })).toBe("XXXX XXXX 0124");
    expect(partialMask({ type: "pan", text: "ABCPE1234F" })).toBe("XXXXXX234F");
    expect(partialMask({ type: "phone", text: "+91 98765 43210" })).toBe("+XX XXXXX X3210");
  });

  it("assigns case-normalized and separator-normalized consistent pseudonyms", () => {
    const input = [
      "First: Priya.Nair@Example.com",
      "Second: priya.nair@example.com",
      "Third: ops@corp.io",
      "Card A: 4111 1111 1111 1111",
      "Card B: 4111-1111-1111-1111",
    ].join("\n");

    const result = processDocument({ text: input, format: "txt", mode: "pseudo" });
    expect(result.sanitized).toContain("First: EMAIL_01");
    expect(result.sanitized).toContain("Second: EMAIL_01");
    expect(result.sanitized).toContain("Third: EMAIL_02");
    expect(result.sanitized).toContain("Card A: CARD_01");
    expect(result.sanitized).toContain("Card B: CARD_01");
    expect(result.pseudoMap).toHaveLength(3);
  });

  it("preserves kept matches when keepSet contains match start offsets", () => {
    const input = "Email a@example.com and phone +91 98765 43210";
    const matches = detect(input);
    expect(matches).toHaveLength(2);
    const keepSet = new Set([matches[0]!.start]);

    const result = processDocument({ text: input, format: "txt", mode: "full", keepSet });
    expect(result.keptCount).toBe(1);
    expect(result.counts.email).toBe(0);
    expect(result.counts.phone).toBe(1);
    expect(result.sanitized).toBe("Email a@example.com and phone [REDACTED]");
  });
});
