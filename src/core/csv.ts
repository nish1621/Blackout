import { detect } from "./detect";
import { emptyCounts, formatReplacement, PseudonymRegistry } from "./redact";
import type { Match, PiiType, PseudoEntry, RedactionMode } from "./types";

interface ParsedCell {
  value: string;
  contentStart: number;
  rawQuotesBefore: number[] | null;
}

/**
 * Neutralizes spreadsheet formula injection before quoting CSV cells on export.
 */
export function neutralizeFormula(cell: string): string {
  if (cell.length === 0) return cell;
  const first = cell.charCodeAt(0);
  if (
    first === 61 || // '='
    first === 43 || // '+'
    first === 45 || // '-'
    first === 64 || // '@'
    first === 9 || // '\t'
    first === 13 // '\r'
  ) {
    return `'${cell}`;
  }
  return cell;
}

/**
 * Escapes and quotes an individual CSV cell per RFC 4180 after optional formula neutralization.
 */
export function csvEscape(cell: string, neutralize = true): string {
  const safe = neutralize ? neutralizeFormula(cell) : cell;
  if (safe.includes('"') || safe.includes(",") || safe.includes("\n") || safe.includes("\r")) {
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
  const outRows: string[] = [];
  for (let r = 0; r < rows.length; r++) {
    const row = rows[r]!;
    const outCells: string[] = [];
    for (let c = 0; c < row.length; c++) {
      outCells.push(csvEscape(row[c]!, neutralize));
    }
    outRows.push(outCells.join(","));
  }
  return outRows.join(lineEnding);
}

const UNQUOTED_FIELD_RE = /[^,\r\n]*/y;
const QUOTED_RUN_RE = /[^"]*/y;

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
        row.push({ value: "", contentStart: i, rawQuotesBefore: null });
        rows.push(row);
      }
      break;
    }

    if (text.charCodeAt(i) === 34) {
      // Quoted field.
      const contentStart = i + 1;
      i++;
      let value = "";
      let rawQuotesBefore: number[] | null = null;

      while (i < n) {
        QUOTED_RUN_RE.lastIndex = i;
        const run = QUOTED_RUN_RE.exec(text)?.[0] ?? "";
        value += run;
        i += run.length;
        if (i >= n) break;

        // text.charCodeAt(i) === 34
        if (i + 1 < n && text.charCodeAt(i + 1) === 34) {
          value += '"';
          if (!rawQuotesBefore) rawQuotesBefore = [];
          rawQuotesBefore.push(value.length - 1);
          i += 2;
          continue;
        }
        i++; // closing quote
        break;
      }

      // Skip any stray characters until delimiter or EOL.
      UNQUOTED_FIELD_RE.lastIndex = i;
      const trailing = UNQUOTED_FIELD_RE.exec(text)?.[0] ?? "";
      i += trailing.length;

      row.push({ value, contentStart, rawQuotesBefore });
    } else {
      // Unquoted field.
      const contentStart = i;
      UNQUOTED_FIELD_RE.lastIndex = i;
      const field = UNQUOTED_FIELD_RE.exec(text)?.[0] ?? "";
      i += field.length;
      row.push({ value: field, contentStart, rawQuotesBefore: null });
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
  if (!cell.rawQuotesBefore) {
    return cell.contentStart + cellOffset;
  }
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

const EMPTY_KEEP_SET: ReadonlySet<number> = new Set<number>();

/**
 * Sanitizes CSV content strictly per cell while sharing a single pseudonym registry across the table.
 */
export function sanitizeCsv(
  text: string,
  mode: RedactionMode,
  keepSet: ReadonlySet<number> = EMPTY_KEEP_SET,
): CsvSanitizeResult {
  const parsed = parseCsvInternal(text);
  const registry = new PseudonymRegistry();
  const counts = emptyCounts();
  let keptCount = 0;
  const allMatches: Match[] = [];
  const hasKeeps = keepSet.size > 0;

  const lineEnding = text.includes("\r\n") ? "\r\n" : "\n";
  const trailingNewline = text.endsWith("\r\n") ? "\r\n" : text.endsWith("\n") ? "\n" : "";

  const outLines: string[] = [];
  const useCache = parsed.length > 50;
  const detectCache = useCache ? new Map<string, Match[]>() : null;

  for (let r = 0; r < parsed.length; r++) {
    const row = parsed[r]!;
    const outCells: string[] = [];
    for (let c = 0; c < row.length; c++) {
      const cell = row[c]!;
      let cellMatches: Match[] | undefined;
      if (detectCache) {
        cellMatches = detectCache.get(cell.value);
        if (!cellMatches) {
          cellMatches = detect(cell.value);
          if (detectCache.size < 4096) {
            detectCache.set(cell.value, cellMatches);
          }
        }
      } else {
        cellMatches = detect(cell.value);
      }

      if (cellMatches.length === 0) {
        outCells.push(csvEscape(cell.value, true));
        continue;
      }

      let sanitizedCell = "";
      let pos = 0;

      for (let mIdx = 0; mIdx < cellMatches.length; mIdx++) {
        const localMatch = cellMatches[mIdx]!;
        const rawStart = mapCellOffsetToRaw(cell, localMatch.start);
        const rawEnd = mapCellOffsetToRaw(cell, localMatch.end);
        allMatches.push({
          type: localMatch.type,
          start: rawStart,
          end: rawEnd,
          text: localMatch.text,
        });

        if (hasKeeps && keepSet.has(rawStart)) {
          keptCount++;
          continue;
        }

        counts[localMatch.type]++;
        sanitizedCell +=
          cell.value.slice(pos, localMatch.start) + formatReplacement(localMatch, mode, registry);
        pos = localMatch.end;
      }

      outCells.push(csvEscape(sanitizedCell + cell.value.slice(pos), true));
    }
    outLines.push(outCells.join(","));
  }

  return {
    matches: allMatches,
    sanitized: outLines.join(lineEnding) + trailingNewline,
    counts,
    keptCount,
    pseudoMap: registry.toArray(),
  };
}
