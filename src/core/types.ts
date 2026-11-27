export type PiiType = "email" | "card" | "aadhaar" | "pan" | "ip" | "phone";

export type RedactionMode = "full" | "partial" | "pseudo";

export type DocumentFormat = "txt" | "csv";

export interface PiiMeta {
  readonly label: string;
  readonly color: string;
  readonly priority: number;
}

export const PII_TYPES: readonly PiiType[] = ["email", "card", "aadhaar", "pan", "ip", "phone"];

export const PII_META: Readonly<Record<PiiType, PiiMeta>> = Object.freeze({
  email: { label: "Email", color: "#7c5cff", priority: 6 },
  card: { label: "Card", color: "#c98b2e", priority: 5 },
  aadhaar: { label: "Aadhaar", color: "#d84b82", priority: 4 },
  pan: { label: "PAN", color: "#e05a32", priority: 4 },
  ip: { label: "IP address", color: "#25a8b0", priority: 3 },
  phone: { label: "Phone", color: "#28a875", priority: 2 },
});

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

export interface ProcessDocumentOptions {
  text: string;
  format: DocumentFormat;
  mode: RedactionMode;
  keepSet?: ReadonlySet<number>;
}

export interface SanitizeRequest {
  requestId: number;
  text: string;
  format: DocumentFormat;
  mode: RedactionMode;
  keepKeys: number[];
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
