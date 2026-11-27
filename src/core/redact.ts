import {
  PII_META,
  PII_TYPES,
  type Match,
  type PiiType,
  type PseudoEntry,
  type RedactionMode,
} from "./types";

const ALPHA_NUM = /[A-Za-z0-9]/;

export function normalizeEntity(type: PiiType, text: string): string {
  return type === "email" ? text.toLowerCase() : text.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
}

function maskIpv4Part(ipv4: string): string {
  const parts = ipv4.split(".");
  return `XXX.XXX.XXX.${parts[3] ?? ""}`;
}

function maskIpv6(address: string): string {
  const alnumCount = address.replace(/[^A-Za-z0-9]/g, "").length;
  if (alnumCount <= 4) {
    return address.replace(/[A-Za-z0-9]/g, "X");
  }

  const groups = address.split(":");
  let lastNonEmpty = -1;
  for (let i = groups.length - 1; i >= 0; i--) {
    if ((groups[i] ?? "").length > 0) {
      lastNonEmpty = i;
      break;
    }
  }

  return groups
    .map((group, idx) => {
      if (group.length === 0) return "";
      if (idx === lastNonEmpty) {
        return group.includes(".") ? maskIpv4Part(group) : group;
      }
      return group.replace(/[A-Za-z0-9]/g, "X");
    })
    .join(":");
}

/**
 * Produces a partially masked representation that preserves non-sensitive structure.
 */
export function partialMask(match: Pick<Match, "type" | "text">): string {
  const s = match.text;

  if (match.type === "email") {
    const at = s.indexOf("@");
    const local = s.slice(0, at);
    const domain = s.slice(at + 1);
    return local.length <= 1 ? `*@${domain}` : `${local.charAt(0)}***@${domain}`;
  }

  if (match.type === "ip") {
    if (s.includes(":")) {
      return maskIpv6(s);
    }
    return maskIpv4Part(s);
  }

  const chars = Array.from(s);
  let kept = 0;
  for (let i = chars.length - 1; i >= 0; i--) {
    const ch = chars[i];
    if (ch !== undefined && ALPHA_NUM.test(ch)) {
      kept++;
      if (kept > 4) {
        chars[i] = "X";
      }
    }
  }
  return chars.join("");
}

/**
 * O(1) deterministic pseudonym allocator shared across a document or CSV table.
 */
export class PseudonymRegistry {
  private readonly entries = new Map<string, PseudoEntry>();
  private readonly rawLabels = new Map<string, string>();
  private readonly typeCounters: Record<PiiType, number> = {
    email: 0,
    card: 0,
    aadhaar: 0,
    pan: 0,
    ip: 0,
    phone: 0,
  };

  getLabel(match: Pick<Match, "type" | "text">): string {
    const rawKey = `${match.type}\0${match.text}`;
    const cachedLabel = this.rawLabels.get(rawKey);
    if (cachedLabel !== undefined) {
      return cachedLabel;
    }

    const key = `${match.type}|${normalizeEntity(match.type, match.text)}`;
    const existing = this.entries.get(key);
    if (existing) {
      if (this.rawLabels.size < 8192) {
        this.rawLabels.set(rawKey, existing.label);
      }
      return existing.label;
    }

    const nextCount = this.typeCounters[match.type] + 1;
    this.typeCounters[match.type] = nextCount;

    const prefix = PII_META[match.type].label.toUpperCase().replace(/\s+/g, "_");
    const label = `${prefix}_${String(nextCount).padStart(2, "0")}`;

    this.entries.set(key, {
      key,
      type: match.type,
      label,
      sample: match.text,
    });
    if (this.rawLabels.size < 8192) {
      this.rawLabels.set(rawKey, label);
    }

    return label;
  }

  toArray(): PseudoEntry[] {
    return Array.from(this.entries.values());
  }
}

export function formatReplacement(
  match: Pick<Match, "type" | "text">,
  mode: RedactionMode,
  registry: PseudonymRegistry,
): string {
  if (mode === "full") {
    return "[REDACTED]";
  }
  if (mode === "partial") {
    return partialMask(match);
  }
  return registry.getLabel(match);
}

export function emptyCounts(): Record<PiiType, number> {
  return {
    email: 0,
    card: 0,
    aadhaar: 0,
    pan: 0,
    ip: 0,
    phone: 0,
  };
}

export function redactText(
  text: string,
  matches: readonly Match[],
  mode: RedactionMode,
  keepSet: ReadonlySet<number> = new Set(),
  registry: PseudonymRegistry = new PseudonymRegistry(),
): { sanitized: string; counts: Record<PiiType, number>; keptCount: number } {
  const counts = emptyCounts();
  let keptCount = 0;
  let out = "";
  let pos = 0;

  for (const m of matches) {
    if (keepSet.has(m.start)) {
      keptCount++;
      continue;
    }
    counts[m.type]++;
    out += text.slice(pos, m.start) + formatReplacement(m, mode, registry);
    pos = m.end;
  }

  out += text.slice(pos);
  return { sanitized: out, counts, keptCount };
}

export { PII_TYPES };
