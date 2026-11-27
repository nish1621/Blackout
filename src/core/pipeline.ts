import { sanitizeCsv } from "./csv";
import { detect } from "./detect";
import { emptyCounts, PseudonymRegistry, redactText } from "./redact";
import type { ProcessDocumentOptions, SanitizeResult } from "./types";

/**
 * Runs end-to-end PII detection and redaction for plain text or CSV documents.
 */
export function processDocument(options: ProcessDocumentOptions, requestId = 0): SanitizeResult {
  const { text, format, mode, keepSet = new Set<number>() } = options;

  if (text.length === 0) {
    return {
      requestId,
      format,
      matches: [],
      sanitized: "",
      counts: emptyCounts(),
      keptCount: 0,
      pseudoMap: [],
    };
  }

  if (format === "csv") {
    const csvResult = sanitizeCsv(text, mode, keepSet);
    return {
      requestId,
      format,
      matches: csvResult.matches,
      sanitized: csvResult.sanitized,
      counts: csvResult.counts,
      keptCount: csvResult.keptCount,
      pseudoMap: csvResult.pseudoMap,
    };
  }

  const matches = detect(text);
  const registry = new PseudonymRegistry();
  const { sanitized, counts, keptCount } = redactText(text, matches, mode, keepSet, registry);

  return {
    requestId,
    format,
    matches,
    sanitized,
    counts,
    keptCount,
    pseudoMap: registry.toArray(),
  };
}
