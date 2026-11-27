const VD: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VP: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const PAN_ENTITY_TYPES = "PCHFATBLJG";
const ALL_SAME_DIGITS = /^(\d)\1+$/;
const HEX_GROUP = /^[0-9A-Fa-f]{1,4}$/;
const EMAIL_LOCAL_CHARS = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/;
const DOMAIN_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
const ALPHA_TLD = /^[A-Za-z]{2,63}$/;
const PUNYCODE_TLD = /^xn--[A-Za-z0-9-]{1,59}$/i;

/**
 * Validates payment card numbers (13-19 digits) using the Luhn mod-10 checksum.
 */
export function luhn(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19 || ALL_SAME_DIGITS.test(digits)) {
    return false;
  }

  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

/**
 * Computes whether a digit string satisfies the Verhoeff D5 checksum.
 */
export function verhoeffChecksum(digits: string): boolean {
  if (digits.length === 0 || !/^\d+$/.test(digits)) {
    return false;
  }

  let checksum = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    const vdRow = VD[checksum];
    const vpRow = VP[i % 8];
    const permuted = vpRow?.[digit];
    const next = permuted === undefined ? undefined : vdRow?.[permuted];
    if (next === undefined) {
      return false;
    }
    checksum = next;
  }
  return checksum === 0;
}

/**
 * Validates 12-digit Indian Aadhaar numbers using the Verhoeff D5 checksum.
 */
export function verhoeff(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length !== 12 || !/^[2-9]/.test(digits) || ALL_SAME_DIGITS.test(digits)) {
    return false;
  }
  return verhoeffChecksum(digits);
}

/**
 * Validates uppercase Indian Permanent Account Numbers (PAN).
 */
export function validPan(value: string): boolean {
  if (!/^[A-Z]{5}\d{4}[A-Z]$/.test(value)) {
    return false;
  }
  const fourth = value.charAt(3);
  return fourth.length === 1 && PAN_ENTITY_TYPES.includes(fourth);
}

/**
 * Validates dotted-quad IPv4 addresses without leading zeros.
 */
export function validIpv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) {
    return false;
  }
  return parts.every((octet) => {
    if (!/^\d{1,3}$/.test(octet)) {
      return false;
    }
    if (octet !== "0" && octet.charCodeAt(0) === 48) {
      return false;
    }
    return Number(octet) <= 255;
  });
}

/**
 * Validates full, compressed, and IPv4-mapped IPv6 addresses.
 */
export function validIpv6(value: string): boolean {
  if (!value.includes(":") || value === "::" || value.includes(":::")) {
    return false;
  }

  const firstDouble = value.indexOf("::");
  if (firstDouble !== -1 && value.indexOf("::", firstDouble + 2) !== -1) {
    return false;
  }

  // Reject single leading/trailing colon (:: is already handled above).
  if (
    (value.startsWith(":") && !value.startsWith("::")) ||
    (value.endsWith(":") && !value.endsWith("::"))
  ) {
    return false;
  }

  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    if (lastColon === -1) {
      return false;
    }
    const ipv4Tail = value.slice(lastColon + 1);
    if (!validIpv4(ipv4Tail)) {
      return false;
    }

    const prefix = value.slice(0, lastColon);
    if (prefix === ":") {
      // "::192.0.2.128" -> prefix before last ":" is ":"
      return true;
    }
    if (prefix.includes("::")) {
      const [leftStr = "", rightStr = ""] = prefix.split("::");
      const left = leftStr ? leftStr.split(":") : [];
      const right = rightStr ? rightStr.split(":") : [];
      return (
        left.every((g) => HEX_GROUP.test(g)) &&
        right.every((g) => HEX_GROUP.test(g)) &&
        left.length + right.length < 6
      );
    }

    const groups = prefix.split(":");
    return groups.length === 6 && groups.every((g) => HEX_GROUP.test(g));
  }

  if (value.includes("::")) {
    const [leftStr = "", rightStr = ""] = value.split("::");
    const left = leftStr ? leftStr.split(":") : [];
    const right = rightStr ? rightStr.split(":") : [];
    if (left.length === 0 && right.length === 0) {
      return false;
    }
    return (
      left.every((g) => HEX_GROUP.test(g)) &&
      right.every((g) => HEX_GROUP.test(g)) &&
      left.length + right.length < 8
    );
  }

  const parts = value.split(":");
  return parts.length === 8 && parts.every((g) => HEX_GROUP.test(g));
}

/**
 * Validates structural email constraints (RFC-aligned lengths, local dots, domain labels, and TLD).
 */
export function validEmail(value: string): boolean {
  if (value.length === 0 || value.length > 254 || /\s/.test(value)) {
    return false;
  }

  const at = value.lastIndexOf("@");
  if (at < 1 || at !== value.indexOf("@")) {
    return false;
  }

  const local = value.slice(0, at);
  const domain = value.slice(at + 1);

  if (
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    !EMAIL_LOCAL_CHARS.test(local)
  ) {
    return false;
  }

  const labels = domain.split(".");
  if (labels.length < 2) {
    return false;
  }

  const tld = labels[labels.length - 1];
  if (!tld || (!ALPHA_TLD.test(tld) && !PUNYCODE_TLD.test(tld))) {
    return false;
  }

  return labels.every(
    (label) => label.length >= 1 && label.length <= 63 && DOMAIN_LABEL.test(label),
  );
}

const INDIAN_BODY_PATTERN = /^(?:[6-9]\d{9}|[6-9]\d{4}([ -])\d{5}|[6-9]\d{2}([ -])\d{3}\2\d{4})$/;
const INDIAN_PREFIXED_PATTERN =
  /^(?:\+91[ -]?|\(\+91\)[ -]?|0[ -]?)(?:[6-9]\d{9}|[6-9]\d{4}([ -])\d{5}|[6-9]\d{2}([ -])\d{3}\2\d{4})$/;
const E164_FORMATTED_PATTERN = /^\+[1-9](?:[\d -]|\(\d{1,5}\)){6,20}$/;

/**
 * Validates Indian mobile numbers (+91, 0, (+91), bare 10-digit) and international E.164 numbers.
 */
export function validPhone(value: string): boolean {
  if (value.length === 0 || /[A-Za-z.]/.test(value)) {
    return false;
  }

  if (INDIAN_BODY_PATTERN.test(value) || INDIAN_PREFIXED_PATTERN.test(value)) {
    return true;
  }

  if (!value.startsWith("+") || !E164_FORMATTED_PATTERN.test(value)) {
    return false;
  }

  // Reject malformed separator runs such as double hyphens or trailing separators.
  if (/[ -]{2}|[ -]$|\([ -]|[ -]\)/.test(value)) {
    return false;
  }

  // Balanced single parenthesized area code at most.
  const openParens = (value.match(/\(/g) ?? []).length;
  const closeParens = (value.match(/\)/g) ?? []).length;
  if (openParens !== closeParens || openParens > 1) {
    return false;
  }

  const digits = value.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 15) {
    return false;
  }

  // Indian country code (+91) with 10-digit subscriber number must start with 6-9.
  if (digits.startsWith("91") && digits.length === 12) {
    const firstSubscriberDigit = digits.charCodeAt(2) - 48;
    return firstSubscriberDigit >= 6 && firstSubscriberDigit <= 9;
  }

  return true;
}
