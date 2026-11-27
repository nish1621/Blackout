import { describe, expect, it } from "vitest";
import { detect } from "../src/core/detect";
import {
  luhn,
  validEmail,
  validIpv4,
  validIpv6,
  validPan,
  validPhone,
  verhoeff,
  verhoeffChecksum,
} from "../src/core/validators";
import { generateLuhnNumber, generateVerhoeffNumber } from "./utils/generators";

describe("luhn validator", () => {
  it("accepts Visa 16-digit cards", () => {
    expect(luhn("4111 1111 1111 1111")).toBe(true);
  });

  it("accepts Amex 15-digit cards", () => {
    expect(luhn("3782 822463 10005")).toBe(true);
  });

  it("accepts Mastercard, Discover, and Diners Club cards", () => {
    expect(luhn("5500000000000004")).toBe(true);
    expect(luhn("6011000990139424")).toBe(true);
    expect(luhn("3056 930902 5904")).toBe(true);
  });

  it("accepts 13-digit and 19-digit Luhn-valid cards", () => {
    expect(luhn(generateLuhnNumber("400000000000"))).toBe(true);
    expect(luhn(generateLuhnNumber("400000000000000000"))).toBe(true);
  });

  it("rejects cards with failing Luhn checksum", () => {
    expect(luhn("4111 1111 1111 1112")).toBe(false);
  });

  it("rejects all-identical-digit cards", () => {
    expect(luhn("0000 0000 0000 0000")).toBe(false);
    expect(luhn("4444444444444444")).toBe(false);
  });

  it("rejects cards shorter than 13 or longer than 19 digits", () => {
    expect(luhn("123456789012")).toBe(false);
    expect(luhn(generateLuhnNumber("4000000000000000000"))).toBe(false);
  });

  it("rejects space-overflow and mixed-separator card boundaries in detection", () => {
    expect(detect("4111 1111 1111 1111 22")).toEqual([]);
    expect(detect("4111-1111-1111-1111-22")).toEqual([]);
    expect(detect("4111 1111-1111 1111")).toEqual([]);
  });
});

describe("verhoeff validator", () => {
  it("validates Wikipedia D5 vector 2363 / 2364", () => {
    expect(verhoeffChecksum("2363")).toBe(true);
    expect(verhoeffChecksum("2364")).toBe(false);
    expect(verhoeff("2363")).toBe(false);
  });

  it("accepts valid 12-digit Aadhaar numbers", () => {
    expect(verhoeff("2345 6789 0124")).toBe(true);
    expect(verhoeff(generateVerhoeffNumber("20000000001"))).toBe(true);
    expect(verhoeff(generateVerhoeffNumber("98765432101"))).toBe(true);
  });

  it("rejects Aadhaar numbers failing Verhoeff checksum", () => {
    expect(verhoeff("2345 6789 0123")).toBe(false);
    const valid = generateVerhoeffNumber("54321098765");
    const bad = `${valid.slice(0, 11)}${(Number(valid[11]) + 1) % 10}`;
    expect(verhoeff(bad)).toBe(false);
  });

  it("rejects Aadhaar starting with 0 or 1", () => {
    expect(verhoeff(generateVerhoeffNumber("12345678901"))).toBe(false);
    expect(verhoeff(generateVerhoeffNumber("02345678901"))).toBe(false);
  });

  it("rejects all-identical 12-digit numbers", () => {
    expect(verhoeff("222222222222")).toBe(false);
    expect(verhoeff("999999999999")).toBe(false);
  });
});

describe("PAN validator", () => {
  it("accepts all 10 valid 4th-character entity codes", () => {
    for (const code of ["P", "C", "H", "F", "A", "T", "B", "L", "J", "G"]) {
      expect(validPan(`ABC${code}E1234F`)).toBe(true);
    }
  });

  it("rejects invalid PAN entity codes and malformed structures", () => {
    expect(validPan("ABCXE1234F")).toBe(false);
    expect(validPan("ABCPE123F")).toBe(false);
    expect(validPan("1BCPE1234F")).toBe(false);
  });

  it("rejects lowercase English lookalike words", () => {
    expect(validPan("build1234x")).toBe(false);
    expect(validPan("patch2024a")).toBe(false);
    expect(validPan("abcpe1234f")).toBe(false);
  });
});

describe("IPv4 and IPv6 validators", () => {
  it("accepts boundary IPv4 addresses 0.0.0.0 and 255.255.255.255", () => {
    expect(validIpv4("0.0.0.0")).toBe(true);
    expect(validIpv4("192.168.4.27")).toBe(true);
    expect(validIpv4("255.255.255.255")).toBe(true);
  });

  it("rejects out-of-range IPv4 octets and leading zeros", () => {
    expect(validIpv4("999.300.1.1")).toBe(false);
    expect(validIpv4("01.2.3.4")).toBe(false);
    expect(validIpv4("192.168.01.1")).toBe(false);
    expect(validIpv4("2.14.0")).toBe(false);
  });

  it("accepts full, compressed, and IPv4-mapped IPv6 addresses", () => {
    expect(validIpv6("::1")).toBe(true);
    expect(validIpv6("2001:db8::")).toBe(true);
    expect(validIpv6("2001:db8:85a3::8a2e:370:7334")).toBe(true);
    expect(validIpv6("2001:0db8:85a3:0000:0000:8a2e:0370:7334")).toBe(true);
    expect(validIpv6("::ffff:192.0.2.128")).toBe(true);
  });

  it("rejects clock times and hex words as IPv6", () => {
    expect(validIpv6("10:30:15")).toBe(false);
    expect(validIpv6("dead:beef")).toBe(false);
  });

  it("rejects double compression, triple colons, bare ::, and bad IPv4 tail", () => {
    expect(validIpv6("2001::db8::1")).toBe(false);
    expect(validIpv6(":::1")).toBe(false);
    expect(validIpv6("::")).toBe(false);
    expect(validIpv6("::ffff:999.0.0.1")).toBe(false);
  });
});

describe("email validator", () => {
  it("accepts standard, single-char local, plus-tagged, and punycode emails", () => {
    expect(validEmail("Priya.Nair@Example.com")).toBe(true);
    expect(validEmail("a@example.com")).toBe(true);
    expect(validEmail("user+tag@sub.domain.co.in")).toBe(true);
    expect(validEmail("user@xn--bcher-kva.xn--p1ai")).toBe(true);
  });

  it("rejects invalid dots, single-letter TLDs, leading/trailing hyphens, and oversized addresses", () => {
    expect(validEmail("a..b@example.com")).toBe(false);
    expect(validEmail(".a@example.com")).toBe(false);
    expect(validEmail("a.@example.com")).toBe(false);
    expect(validEmail("a@b")).toBe(false);
    expect(validEmail("a@b.c")).toBe(false);
    expect(validEmail("a@-b.com")).toBe(false);
    expect(validEmail(`${"a".repeat(65)}@example.com`)).toBe(false);
    expect(validEmail(`${"a".repeat(64)}@${"b.".repeat(95)}com`)).toBe(false);
  });
});

describe("phone validator", () => {
  it("accepts Indian mobile formats (+91, (+91), 0, bare, 5-5, 3-3-4)", () => {
    expect(validPhone("+91 98765 43210")).toBe(true);
    expect(validPhone("+919876543210")).toBe(true);
    expect(validPhone("(+91) 98765 43210")).toBe(true);
    expect(validPhone("(+91) 987-654-3210")).toBe(true);
    expect(validPhone("09876543210")).toBe(true);
    expect(validPhone("0 987 654 3210")).toBe(true);
    expect(validPhone("9876543210")).toBe(true);
    expect(validPhone("98765-43210")).toBe(true);
    expect(validPhone("987 654 3210")).toBe(true);
  });

  it("accepts international E.164 phone numbers", () => {
    expect(validPhone("+1 415 555 0199")).toBe(true);
    expect(validPhone("+1 (415) 555-0199")).toBe(true);
    expect(validPhone("+44 20 7946 0958")).toBe(true);
    expect(validPhone("+65 6123 4567")).toBe(true);
  });

  it("rejects 10-digit IDs starting with 0-5 and invalid +91 subscribers", () => {
    expect(validPhone("1234567890")).toBe(false);
    expect(validPhone("5876543210")).toBe(false);
    expect(validPhone("+91 1234567890")).toBe(false);
  });

  it("rejects decimals, order IDs, and out-of-range E.164 lengths", () => {
    expect(validPhone("9876543210.55")).toBe(false);
    expect(validPhone("ORD-2024-1234567")).toBe(false);
    expect(validPhone("+123456")).toBe(false);
    expect(validPhone("+1234567890123456")).toBe(false);
    expect(validPhone("+0123456789")).toBe(false);
  });
});
