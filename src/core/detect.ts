import { PII_META, type Match, type PiiType } from "./types";
import {
  luhn,
  validEmail,
  validIpv4,
  validIpv6,
  validPan,
  validPhone,
  verhoeff,
} from "./validators";

function isAsciiDigit(code: number): boolean {
  return code >= 48 && code <= 57;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiAlnum(code: number): boolean {
  return isAsciiDigit(code) || isAsciiLetter(code);
}

function isWordChar(code: number): boolean {
  return isAsciiAlnum(code) || code === 95; // _
}

function isHexChar(code: number): boolean {
  return isAsciiDigit(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function isEmailLocalChar(code: number): boolean {
  if (isAsciiAlnum(code)) return true;
  switch (code) {
    case 33: // !
    case 35: // #
    case 36: // $
    case 37: // %
    case 38: // &
    case 39: // '
    case 42: // *
    case 43: // +
    case 45: // -
    case 46: // .
    case 47: // /
    case 61: // =
    case 63: // ?
    case 94: // ^
    case 95: // _
    case 96: // `
    case 123: // {
    case 124: // |
    case 125: // }
    case 126: // ~
      return true;
    default:
      return false;
  }
}

function isEmailDomainChar(code: number): boolean {
  return isAsciiAlnum(code) || code === 45 || code === 46; // - or .
}

function scanEmails(text: string, out: Match[]): void {
  const n = text.length;
  let pos = 0;

  while (pos < n) {
    const at = text.indexOf("@", pos);
    if (at === -1) break;
    pos = at + 1;

    if (at === 0 || at === n - 1) continue;

    // Expand left up to 65 chars to detect overflow > 64 without backtracking.
    let left = at - 1;
    let localCount = 0;
    while (left >= 0 && localCount <= 65 && isEmailLocalChar(text.charCodeAt(left))) {
      left--;
      localCount++;
    }
    const start = left + 1;
    if (localCount === 0 || localCount > 64) continue;
    if (start > 0 && text.charCodeAt(start - 1) === 64) continue;

    // Expand right across domain characters.
    let right = at + 1;
    const maxRight = Math.min(n, start + 256);
    while (right < maxRight && isEmailDomainChar(text.charCodeAt(right))) {
      right++;
    }

    // Trim a single trailing sentence period if preceded by alnum and not followed by alnum.
    if (
      right - at > 2 &&
      text.charCodeAt(right - 1) === 46 &&
      isAsciiAlnum(text.charCodeAt(right - 2)) &&
      (right === n || !isAsciiAlnum(text.charCodeAt(right)))
    ) {
      right--;
    }

    if (right <= at + 1 || right - start > 254) continue;
    const nextCode = right < n ? text.charCodeAt(right) : -1;
    if (nextCode === 64 || isWordChar(nextCode)) continue;

    const candidate = text.slice(start, right);
    if (validEmail(candidate)) {
      out.push({ type: "email", start, end: right, text: candidate });
    }
  }
}

function countDigitsFrom(text: string, start: number, maxLen: number): number {
  const limit = Math.min(text.length, start + maxLen);
  let count = 0;
  for (let i = start; i < limit; i++) {
    if (!isAsciiDigit(text.charCodeAt(i))) break;
    count++;
  }
  return count;
}

function hasCardLeftBoundary(text: string, i: number): boolean {
  if (i === 0) return true;
  const prev = text.charCodeAt(i - 1);
  if (isAsciiDigit(prev) || prev === 45 || prev === 46 || prev === 43) {
    return false;
  }
  if (prev === 32 && i >= 2 && isAsciiDigit(text.charCodeAt(i - 2))) {
    return false;
  }
  return true;
}

function hasCardRightBoundary(text: string, end: number): boolean {
  if (end >= text.length) return true;
  const next = text.charCodeAt(end);
  if (isAsciiDigit(next) || next === 45 || next === 46) {
    return false;
  }
  if (next === 32 && end + 1 < text.length && isAsciiDigit(text.charCodeAt(end + 1))) {
    return false;
  }
  return true;
}

const CARD_CANDIDATE_RE = /\d{13,19}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{4}[ -]\d{6}[ -]\d{4,5}/g;

function scanCards(text: string, out: Match[]): void {
  if (text.length < 13) return;
  CARD_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CARD_CANDIDATE_RE.exec(text)) !== null) {
    const candidate = m[0];
    const start = m.index;
    const end = start + candidate.length;

    if (!hasCardLeftBoundary(text, start) || !hasCardRightBoundary(text, end)) {
      continue;
    }

    // Require uniform separator (no mixing '-' and ' ') for separated formats.
    if (
      candidate.length > 4 &&
      (candidate.charCodeAt(4) === 32 || candidate.charCodeAt(4) === 45)
    ) {
      const sep = candidate.charCodeAt(4);
      const otherSep = sep === 32 ? "-" : " ";
      if (candidate.includes(otherSep)) continue;
    }

    if (luhn(candidate)) {
      out.push({ type: "card", start, end, text: candidate });
    }
  }
}

const AADHAAR_CANDIDATE_RE = /[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}/g;

function scanAadhaar(text: string, out: Match[]): void {
  if (text.length < 12) return;
  AADHAAR_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = AADHAAR_CANDIDATE_RE.exec(text)) !== null) {
    const candidate = m[0];
    const start = m.index;
    const end = start + candidate.length;

    if (!hasCardLeftBoundary(text, start) || !hasCardRightBoundary(text, end)) {
      continue;
    }

    // Explicit guard: do not misclassify +91 + 10-digit Indian phone as Aadhaar.
    if (
      start > 0 &&
      text.charCodeAt(start - 1) === 43 &&
      text.charCodeAt(start) === 57 &&
      text.charCodeAt(start + 1) === 49
    ) {
      continue;
    }

    // Require uniform separator for 14-char separated Aadhaar.
    if (candidate.length === 14 && candidate.charCodeAt(4) !== candidate.charCodeAt(9)) {
      continue;
    }

    if (verhoeff(candidate)) {
      out.push({ type: "aadhaar", start, end, text: candidate });
    }
  }
}

const PAN_CANDIDATE_RE = /[A-Z]{5}\d{4}[A-Z]/g;
const HAS_UPPER_RE = /[A-Z]/;

function scanPan(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 10 || !HAS_UPPER_RE.test(text)) return;
  PAN_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PAN_CANDIDATE_RE.exec(text)) !== null) {
    const start = m.index;
    const end = start + 10;
    if (start > 0 && isAsciiAlnum(text.charCodeAt(start - 1))) continue;
    if (end < n && isAsciiAlnum(text.charCodeAt(end))) continue;
    if (validPan(m[0])) {
      out.push({ type: "pan", start, end, text: m[0] });
    }
  }
}

const IPV4_CANDIDATE_RE = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/g;

function scanIpv4(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 7 || !text.includes(".")) return;
  IPV4_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IPV4_CANDIDATE_RE.exec(text)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    const leftCode = start > 0 ? text.charCodeAt(start - 1) : -1;
    const rightCode = end < n ? text.charCodeAt(end) : -1;
    if (isAsciiLetter(leftCode) || leftCode === 46 || isAsciiDigit(leftCode)) continue;
    if (isAsciiLetter(rightCode) || rightCode === 46 || isAsciiDigit(rightCode)) continue;

    if (validIpv4(m[0])) {
      out.push({ type: "ip", start, end, text: m[0] });
    }
  }
}

function isIpv6RunChar(code: number): boolean {
  return isHexChar(code) || code === 58 || code === 46; // hex, :, .
}

function scanIpv6(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 3 || !text.includes(":")) return;
  let pos = 0;

  while (pos < n) {
    const colon = text.indexOf(":", pos);
    if (colon === -1) break;

    let start = colon;
    while (start > 0 && isIpv6RunChar(text.charCodeAt(start - 1))) {
      start--;
    }

    let j = colon + 1;
    while (j < n && isIpv6RunChar(text.charCodeAt(j))) {
      j++;
    }

    let end = j;
    if (
      end > start + 2 &&
      text.charCodeAt(end - 1) === 46 &&
      (end === n || !isAsciiAlnum(text.charCodeAt(end)))
    ) {
      end--;
    }

    const leftCode = start > 0 ? text.charCodeAt(start - 1) : -1;
    const rightCode = end < n ? text.charCodeAt(end) : -1;
    const leftOk = !isWordChar(leftCode) && leftCode !== 58;
    const rightOk = !isWordChar(rightCode) && rightCode !== 58;

    if (leftOk && rightOk && end - start >= 3 && end - start <= 45) {
      const candidate = text.slice(start, end);
      if (validIpv6(candidate)) {
        out.push({ type: "ip", start, end, text: candidate });
      }
    }

    pos = j + 1;
  }
}

function isPhoneLeftBoundary(text: string, i: number): boolean {
  if (i === 0) return true;
  const prev = text.charCodeAt(i - 1);
  return !isWordChar(prev) && prev !== 46 && prev !== 45;
}

function isPhoneRightBoundary(text: string, end: number): boolean {
  if (end >= text.length) return true;
  const next = text.charCodeAt(end);
  if (isWordChar(next) || next === 45) {
    return false;
  }
  if (next === 46 && end + 1 < text.length && isAsciiDigit(text.charCodeAt(end + 1))) {
    return false;
  }
  return true;
}

function isPhoneCandidateChar(code: number): boolean {
  return isAsciiDigit(code) || code === 32 || code === 45 || code === 40 || code === 41;
}

const PHONE_START_RE = /\(\+91\)|\+[1-9]|0[ -]?[6-9]|[6-9]/g;

function scanPhones(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 8) return;
  PHONE_START_RE.lastIndex = 0;
  let m: RegExpExecArray | null;

  while ((m = PHONE_START_RE.exec(text)) !== null) {
    const i = m.index;
    if (!isPhoneLeftBoundary(text, i)) {
      continue;
    }

    const ch = text.charCodeAt(i);
    const isPlus = ch === 43; // +
    const isParenPlus = ch === 40; // (+91)

    if (isPlus || isParenPlus) {
      let parenDepth = isParenPlus ? 1 : 0;
      let end = isParenPlus ? i + 2 : i + 1;
      const maxEnd = Math.min(n, i + 25);
      while (end < maxEnd) {
        const c = text.charCodeAt(end);
        if (c === 40) {
          if (parenDepth > 0) break;
          parenDepth++;
        } else if (c === 41) {
          if (parenDepth === 0) break;
          parenDepth--;
        } else if (!isPhoneCandidateChar(c)) {
          break;
        }
        end++;
      }
      while (end > i + 1 && (text.charCodeAt(end - 1) === 32 || text.charCodeAt(end - 1) === 45)) {
        end--;
      }

      if (end - i >= 8 && isPhoneRightBoundary(text, end)) {
        const candidate = text.slice(i, end);
        if (validPhone(candidate)) {
          out.push({ type: "phone", start: i, end, text: candidate });
          // Ensure inner bare 10-digit Indian phone isn't skipped if needed, or advance past prefix.
        }
      }
      if (isPlus || isParenPlus) {
        PHONE_START_RE.lastIndex = i + 1;
      }
      continue;
    }

    // Indian 0-prefixed or bare 10-digit formats.
    let bodyStart = i;
    if (ch === 48) {
      let next = i + 1;
      if (next < n && (text.charCodeAt(next) === 32 || text.charCodeAt(next) === 45)) {
        next++;
      }
      bodyStart = next;
    }

    const d1 = countDigitsFrom(text, bodyStart, 11);
    let end = -1;

    if (d1 === 10) {
      end = bodyStart + 10;
    } else if (d1 === 5 && bodyStart + 5 < n) {
      const sep = text.charCodeAt(bodyStart + 5);
      if ((sep === 32 || sep === 45) && countDigitsFrom(text, bodyStart + 6, 6) === 5) {
        end = bodyStart + 11;
      }
    } else if (d1 === 3 && bodyStart + 3 < n) {
      const sep = text.charCodeAt(bodyStart + 3);
      if (
        (sep === 32 || sep === 45) &&
        countDigitsFrom(text, bodyStart + 4, 4) === 3 &&
        bodyStart + 7 < n &&
        text.charCodeAt(bodyStart + 7) === sep &&
        countDigitsFrom(text, bodyStart + 8, 5) === 4
      ) {
        end = bodyStart + 12;
      }
    }

    if (end !== -1 && isPhoneRightBoundary(text, end)) {
      const candidate = text.slice(i, end);
      if (validPhone(candidate)) {
        out.push({ type: "phone", start: i, end, text: candidate });
      }
    }
  }
}

/**
 * Resolves overlapping PII candidates by type priority, length, and start offset.
 */
export function resolveOverlaps(candidates: readonly Match[]): Match[] {
  if (candidates.length === 0) return [];
  if (candidates.length === 1) return [...candidates];

  const sorted = [...candidates].sort(
    (a, b) =>
      PII_META[b.type].priority - PII_META[a.type].priority ||
      b.end - b.start - (a.end - a.start) ||
      a.start - b.start,
  );

  let maxEnd = 0;
  for (const m of sorted) {
    if (m.end > maxEnd) maxEnd = m.end;
  }

  const used = new Uint8Array(maxEnd);
  const accepted: Match[] = [];

  for (const m of sorted) {
    let free = true;
    for (let idx = m.start; idx < m.end; idx++) {
      if (used[idx] !== 0) {
        free = false;
        break;
      }
    }
    if (free) {
      used.fill(1, m.start, m.end);
      accepted.push(m);
    }
  }

  return accepted.sort((a, b) => a.start - b.start);
}

const HAS_DIGIT_RE = /\d/;

/**
 * Detects all non-overlapping PII spans in linear time without backtracking regexes.
 */
export function detect(text: string): Match[] {
  if (text.length < 6) return [];

  const candidates: Match[] = [];
  if (text.includes("@")) {
    scanEmails(text, candidates);
  }
  if (text.includes(":")) {
    scanIpv6(text, candidates);
  }
  if (HAS_DIGIT_RE.test(text)) {
    scanPan(text, candidates);
    scanIpv4(text, candidates);
    scanPhones(text, candidates);
    scanAadhaar(text, candidates);
    scanCards(text, candidates);
  }

  return resolveOverlaps(candidates);
}

export function getPriority(type: PiiType): number {
  return PII_META[type].priority;
}
