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

function isAsciiUpper(code: number): boolean {
  return code >= 65 && code <= 90;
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
  // .!#$%&'*+/=?^_`{|}~-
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
    if (start > 0 && text.charCodeAt(start - 1) === 64) continue; // adjacent '@'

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
  // Reject adjacent digits, hyphens, dots, '+', or digit+space.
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

function scanCards(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 13) return;
  for (let i = 0; i < n; i++) {
    if (!isAsciiDigit(text.charCodeAt(i))) {
      continue;
    }
    if (!hasCardLeftBoundary(text, i)) {
      while (i + 1 < n && isAsciiDigit(text.charCodeAt(i + 1))) i++;
      continue;
    }

    const firstRun = countDigitsFrom(text, i, 20);
    if (firstRun >= 13 && firstRun <= 19) {
      const end = i + firstRun;
      if (hasCardRightBoundary(text, end)) {
        const candidate = text.slice(i, end);
        if (luhn(candidate)) {
          out.push({ type: "card", start: i, end, text: candidate });
        }
      }
      continue;
    }

    if (firstRun !== 4 || i + 4 >= n) continue;
    const sep = text.charCodeAt(i + 4);
    if (sep !== 32 && sep !== 45) continue;

    const g2Start = i + 5;
    const g2Len = countDigitsFrom(text, g2Start, 7);

    // 4-4-4-x (1..7)
    if (g2Len === 4 && g2Start + 4 < n && text.charCodeAt(g2Start + 4) === sep) {
      const g3Start = g2Start + 5;
      const g3Len = countDigitsFrom(text, g3Start, 5);
      if (g3Len === 4 && g3Start + 4 < n && text.charCodeAt(g3Start + 4) === sep) {
        const g4Start = g3Start + 5;
        const g4Len = countDigitsFrom(text, g4Start, 8);
        if (g4Len >= 1 && g4Len <= 7) {
          const end = g4Start + g4Len;
          if (hasCardRightBoundary(text, end)) {
            const candidate = text.slice(i, end);
            if (luhn(candidate)) {
              out.push({ type: "card", start: i, end, text: candidate });
            }
          }
        }
      }
    }

    // 4-6-5 (Amex) or 4-6-4 (Diners)
    if (g2Len === 6 && g2Start + 6 < n && text.charCodeAt(g2Start + 6) === sep) {
      const g3Start = g2Start + 7;
      const g3Len = countDigitsFrom(text, g3Start, 6);
      if (g3Len === 4 || g3Len === 5) {
        const end = g3Start + g3Len;
        if (hasCardRightBoundary(text, end)) {
          const candidate = text.slice(i, end);
          if (luhn(candidate)) {
            out.push({ type: "card", start: i, end, text: candidate });
          }
        }
      }
    }
  }
}

function scanAadhaar(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 12) return;
  for (let i = 0; i < n; i++) {
    const first = text.charCodeAt(i);
    if (!isAsciiDigit(first)) continue;
    if (!hasCardLeftBoundary(text, i)) {
      while (i + 1 < n && isAsciiDigit(text.charCodeAt(i + 1))) i++;
      continue;
    }
    // Aadhaar must start with 2-9.
    if (first < 50 || first > 57) {
      while (i + 1 < n && isAsciiDigit(text.charCodeAt(i + 1))) i++;
      continue;
    }

    // Explicit guard: do not misclassify +91 + 10-digit Indian phone as Aadhaar.
    if (
      i > 0 &&
      text.charCodeAt(i - 1) === 43 &&
      text.charCodeAt(i) === 57 &&
      text.charCodeAt(i + 1) === 49
    ) {
      continue;
    }

    const run1 = countDigitsFrom(text, i, 13);
    let end = -1;

    if (run1 === 12) {
      end = i + 12;
    } else if (run1 === 4 && i + 4 < n) {
      const sep = text.charCodeAt(i + 4);
      if (sep === 32 || sep === 45) {
        const g2Start = i + 5;
        if (
          countDigitsFrom(text, g2Start, 5) === 4 &&
          g2Start + 4 < n &&
          text.charCodeAt(g2Start + 4) === sep
        ) {
          const g3Start = g2Start + 5;
          if (countDigitsFrom(text, g3Start, 5) === 4) {
            end = g3Start + 4;
          }
        }
      }
    }

    if (end !== -1 && hasCardRightBoundary(text, end)) {
      const candidate = text.slice(i, end);
      if (verhoeff(candidate)) {
        out.push({ type: "aadhaar", start: i, end, text: candidate });
      }
    }
  }
}

function scanPan(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 10) return;
  for (let i = 0; i <= n - 10; i++) {
    if (!isAsciiUpper(text.charCodeAt(i)) || !isAsciiDigit(text.charCodeAt(i + 5))) continue;
    if (i > 0 && isAsciiAlnum(text.charCodeAt(i - 1))) continue;
    if (i + 10 < n && isAsciiAlnum(text.charCodeAt(i + 10))) continue;

    const candidate = text.slice(i, i + 10);
    if (validPan(candidate)) {
      out.push({ type: "pan", start: i, end: i + 10, text: candidate });
      i += 9;
    }
  }
}

function scanIpv4(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 7 || !text.includes(".")) return;
  let i = 0;
  while (i < n) {
    if (!isAsciiDigit(text.charCodeAt(i))) {
      i++;
      continue;
    }

    let j = i;
    while (j < n) {
      const c = text.charCodeAt(j);
      if (isAsciiDigit(c) || c === 46) {
        j++;
      } else {
        break;
      }
    }

    const leftCode = i > 0 ? text.charCodeAt(i - 1) : -1;
    const rightCode = j < n ? text.charCodeAt(j) : -1;
    const leftOk = !isAsciiLetter(leftCode) && leftCode !== 46 && !isAsciiDigit(leftCode);
    const rightOk = !isAsciiLetter(rightCode) && rightCode !== 46 && !isAsciiDigit(rightCode);

    if (leftOk && rightOk && j - i >= 7 && j - i <= 15) {
      const candidate = text.slice(i, j);
      if (validIpv4(candidate)) {
        out.push({ type: "ip", start: i, end: j, text: candidate });
      }
    }
    i = j;
  }
}

function isIpv6RunChar(code: number): boolean {
  return isHexChar(code) || code === 58 || code === 46; // hex, :, .
}

function scanIpv6(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 3 || !text.includes(":")) return;
  let i = 0;
  while (i < n) {
    if (!isHexChar(text.charCodeAt(i)) && text.charCodeAt(i) !== 58) {
      i++;
      continue;
    }

    let j = i;
    let hasColon = false;
    while (j < n && isIpv6RunChar(text.charCodeAt(j))) {
      if (text.charCodeAt(j) === 58) {
        hasColon = true;
      }
      j++;
    }

    if (hasColon) {
      let end = j;
      // Trim trailing sentence dot when not followed by digits/alnum.
      if (
        end > i + 2 &&
        text.charCodeAt(end - 1) === 46 &&
        (end === n || !isAsciiAlnum(text.charCodeAt(end)))
      ) {
        end--;
      }

      const leftCode = i > 0 ? text.charCodeAt(i - 1) : -1;
      const rightCode = end < n ? text.charCodeAt(end) : -1;
      const leftOk = !isWordChar(leftCode) && leftCode !== 58;
      const rightOk = !isWordChar(rightCode) && rightCode !== 58;

      if (leftOk && rightOk && end - i >= 3 && end - i <= 45) {
        const candidate = text.slice(i, end);
        if (validIpv6(candidate)) {
          out.push({ type: "ip", start: i, end, text: candidate });
        }
      }
    }

    i = j;
  }
}

function isPhoneLeftBoundary(text: string, i: number): boolean {
  if (i === 0) return true;
  const prev = text.charCodeAt(i - 1);
  return !isWordChar(prev) && prev !== 46 && prev !== 45; // not [\w.-]
}

function isPhoneRightBoundary(text: string, end: number): boolean {
  if (end >= text.length) return true;
  const next = text.charCodeAt(end);
  if (isWordChar(next) || next === 45) {
    return false;
  }
  // Reject decimals like 9876543210.55 while allowing trailing sentence periods.
  if (next === 46 && end + 1 < text.length && isAsciiDigit(text.charCodeAt(end + 1))) {
    return false;
  }
  return true;
}

function isPhoneCandidateChar(code: number): boolean {
  return isAsciiDigit(code) || code === 32 || code === 45 || code === 40 || code === 41;
}

function scanPhones(text: string, out: Match[]): void {
  const n = text.length;
  if (n < 8) return;

  for (let i = 0; i < n; i++) {
    const ch = text.charCodeAt(i);
    const isPlus = ch === 43; // +
    const isParenPlus = ch === 40 && i + 1 < n && text.charCodeAt(i + 1) === 43; // (+
    const isZero = ch === 48; // 0
    const isIndianStart = ch >= 54 && ch <= 57; // 6-9

    if (!isPlus && !isParenPlus && !isZero && !isIndianStart) {
      continue;
    }
    if (!isPhoneLeftBoundary(text, i)) {
      continue;
    }

    if (isPlus || isParenPlus) {
      // Scan bounded E.164 / (+91) span without eating unmatched closing parentheses.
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
      // Trim trailing space/hyphen if any.
      while (end > i + 1 && (text.charCodeAt(end - 1) === 32 || text.charCodeAt(end - 1) === 45)) {
        end--;
      }

      if (end - i >= 8 && isPhoneRightBoundary(text, end)) {
        const candidate = text.slice(i, end);
        if (validPhone(candidate)) {
          out.push({ type: "phone", start: i, end, text: candidate });
        }
      }
      continue;
    }

    // Indian 0-prefixed or bare 10-digit formats.
    let bodyStart = i;
    if (isZero) {
      let next = i + 1;
      if (next < n && (text.charCodeAt(next) === 32 || text.charCodeAt(next) === 45)) {
        next++;
      }
      if (next >= n || text.charCodeAt(next) < 54 || text.charCodeAt(next) > 57) {
        continue;
      }
      bodyStart = next;
    }

    // Try 10 compact, 5-5, or 3-3-4 starting at bodyStart.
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

  // Interval acceptance sorted by priority; binary search or linear check over accepted ranges?
  // Wait: using a sorted interval list or Uint8Array? For 5 MB input, Uint8Array(5_000_000) is 5 MB,
  // whereas checking accepted non-overlapping spans or Uint8Array(text.length) is super fast!
  // Let's keep accepted intervals in an array sorted by start if few matches, OR find maxEnd for Uint8Array!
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

function countAsciiDigits(text: string): number {
  let digits = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c >= 48 && c <= 57) {
      digits++;
      if (digits >= 13) return digits;
    }
  }
  return digits;
}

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

  const digitCount = countAsciiDigits(text);
  if (digitCount >= 4) {
    scanPan(text, candidates);
    scanIpv4(text, candidates);
    if (digitCount >= 7) {
      scanPhones(text, candidates);
      if (digitCount >= 12) {
        scanAadhaar(text, candidates);
        if (digitCount >= 13) {
          scanCards(text, candidates);
        }
      }
    }
  }

  return resolveOverlaps(candidates);
}

export function getPriority(type: PiiType): number {
  return PII_META[type].priority;
}
