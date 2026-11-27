import { detect } from "./detect";
import { emptyCounts, PseudonymRegistry, redactText } from "./redact";
import type { Match, PiiType, PseudoEntry, RedactionMode } from "./types";

interface ParsedCell {
  value: string;
  contentStart: number;
  rawQuotesBefore: number[];
}

const FORMULA_PREFIX = /^[=+\-@\t\r]/;

/**
 * Neutralizes spreadsheet formula injection before quoting CSV cells on export.
 */
export function neutralizeFormula(cell: string): string {
  return FORMULA_PREFIX.test(cell) ? `'${cell}` : cell;
}

/**
 * Escapes and quotes an individual CSV cell per RFC 4180 after optional formula neutralization.
 */
export function csvEscape(cell: string, neutralize = true): string {
  const safe = neutralize ? neutralizeFormula(cell) : cell;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Serializes a 2D table of strings into an RFC 4180 CSV string.
 */
export function serializeCsv(
  rows: readonly (readonly string[])[],
  options: { neutralize?: boolean; lineEnding?: "\r\n" | "\n" } = {},
): string {
  const neutralize = options.neutralize ?? true;
  const lineEnding = options.lineEnding ?? "\r\n";
  return rows
    .map((row) => row.map((cell) => csvEscape(cell, neutralize)).join(","))
    .join(lineEnding);
}

function parseCsvInternal(text: string): ParsedCell[][] {
  if (text.length === 0) return [];

  const rows: ParsedCell[][] = [];
  let row: ParsedCell[] = [];
  const n = text.length;
  let i = 0;

  while (i <= n) {
    if (i === n) {
      // Only push a trailing empty cell if we are right after a comma in an open row.
      if (row.length > 0) {
        row.push({ value: "", contentStart: i, rawQuotesBefore: [] });
        rows.push(row);
      }
      break;
    }

    if (text.charCodeAt(i) === 34) {
      // Quoted field.
      const contentStart = i + 1;
      i++;
      let value = "";
      const rawQuotesBefore: number[] = [];

      while (i < n) {
        const c = text.charCodeAt(i);
        if (c === 34) {
          if (i + 1 < n && text.charCodeAt(i + 1) === 34) {
            value += '"';
            rawQuotesBefore.push(value.length - 1);
            i += 2;
            continue;
          }
          i++; // closing quote
          break;
        }
        value += text.charAt(i);
        i++;
      }

      // Skip any stray characters until delimiter or EOL.
      while (
        i < n &&
        text.charCodeAt(i) !== 44 &&
        text.charCodeAt(i) !== 10 &&
        text.charCodeAt(i) !== 13
      ) {
        i++;
      }

      row.push({ value, contentStart, rawQuotesBefore });
    } else {
      // Unquoted field.
      const contentStart = i;
      while (
        i < n &&
        text.charCodeAt(i) !== 44 &&
        text.charCodeAt(i) !== 10 &&
        text.charCodeAt(i) !== 13
      ) {
        i++;
      }
      row.push({ value: text.slice(contentStart, i), contentStart, rawQuotesBefore: [] });
    }

    if (i < n && text.charCodeAt(i) === 44) {
      i++; // consume comma; loop handles trailing empty cell if i === n
      continue;
    }

    if (i < n && text.charCodeAt(i) === 13) {
      i++;
      if (i < n && text.charCodeAt(i) === 10) i++;
      rows.push(row);
      row = [];
      if (i === n) break; // trailing CRLF does not create an extra empty row
      continue;
    }

    if (i < n && text.charCodeAt(i) === 10) {
      i++;
      rows.push(row);
      row = [];
      if (i === n) break; // trailing LF does not create an extra empty row
      continue;
    }

    rows.push(row);
    break;
  }

  return rows;
}

/**
 * Parses an RFC 4180 CSV string into rows of string cells.
 */
export function parseCsv(text: string): string[][] {
  return parseCsvInternal(text).map((row) => row.map((cell) => cell.value));
}

function mapCellOffsetToRaw(cell: ParsedCell, cellOffset: number): number {
  let extraQuotes = 0;
  for (const quoteIdx of cell.rawQuotesBefore) {
    if (quoteIdx < cellOffset) {
      extraQuotes++;
    } else {
      break;
    }
  }
  return cell.contentStart + cellOffset + extraQuotes;
}

export interface CsvSanitizeResult {
  matches: Match[];
  sanitized: string;
  counts: Record<PiiType, number>;
  keptCount: number;
  pseudoMap: PseudoEntry[];
}

/**
 * Sanitizes CSV content strictly per cell while sharing a single pseudonym registry across the table.
 */
export function sanitizeCsv(
  text: string,
  mode: RedactionMode,
  keepSet: ReadonlySet<number> = new Set(),
): CsvSanitizeResult {
  const parsed = parseCsvInternal(text);
  const registry = new PseudonymRegistry();
  const counts = emptyCounts();
  let keptCount = 0;
  const allMatches: Match[] = [];

  const sanitizedRows: string[][] = parsed.map((row) =>
    row.map((cell) => {
      const cellMatches = detect(cell.value);
      if (cellMatches.length === 0) {
        return cell.value;
      }

      const mappedMatches: Match[] = cellMatches.map((m) => ({
        type: m.type,
        start: mapCellOffsetToRaw(cell, m.start),
        end: mapCellOffsetToRaw(cell, m.end),
        text: m.text,
      }));
      allMatches.push(...mappedMatches);

      // Translate raw-offset keepSet into cell-local keepSet.
      const localKeepSet = new Set<number>();
      for (let idx = 0; idx < cellMatches.length; idx++) {
        const localMatch = cellMatches[idx];
        const rawMatch = mappedMatches[idx];
        if (localMatch && rawMatch && keepSet.has(rawMatch.start)) {
          localKeepSet.add(localMatch.start);
        }
      }

      const result = redactText(cell.value, cellMatches, mode, localKeepSet, registry);
      keptCount += result.keptCount;
      for (const type of Object.keys(counts) as PiiType[]) {
        counts[type] += result.counts[type];
      }
      return result.sanitized;
    }),
  );

  const lineEnding = text.includes("\r\n") ? "\r\n" : "\n";
  const trailingNewline = text.endsWith("\r\n") ? "\r\n" : text.endsWith("\n") ? "\n" : "";
  const body = serializeCsv(sanitizedRows, { neutralize: true, lineEnding });

  return {
    matches: allMatches.sort((a, b) => a.start - b.start),
    sanitized: body + trailingNewline,
    counts,
    keptCount,
    pseudoMap: registry.toArray(),
  };
}
