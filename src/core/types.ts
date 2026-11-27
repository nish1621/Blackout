export type PiiType = "email" | "card" | "aadhaar" | "pan" | "ip" | "phone";

export type RedactionMode = "full" | "partial" | "pseudo";

export type DocumentFormat = "txt" | "csv";

export interface Match {
  type: PiiType;
  start: number;
  end: number;
  text: string;
}

export interface PseudoEntry {
  key: string;
  type: PiiType;
  label: string;
  sample: string;
}

export interface SanitizeRequest {
  requestId: number;
  text: string;
  format: DocumentFormat;
  mode: RedactionMode;
  keepKeys: string[];
}

export interface SanitizeResult {
  requestId: number;
  format: DocumentFormat;
  matches: Match[];
  sanitized: string;
  counts: Record<PiiType, number>;
  keptCount: number;
  pseudoMap: PseudoEntry[];
}
