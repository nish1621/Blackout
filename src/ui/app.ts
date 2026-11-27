import { serializeCsv } from "../core/csv";
import { emptyCounts, formatReplacement, PseudonymRegistry } from "../core/redact";
import { SAMPLE_TEXT } from "../core/sample";
import {
  PII_META,
  PII_TYPES,
  type DocumentFormat,
  type Match,
  type PiiType,
  type RedactionMode,
  type SanitizeResult,
} from "../core/types";
import { createSanitizeClient, type SanitizeClient } from "../worker/client";

export const MAX_BYTES = 2 * 1024 * 1024;
const RENDER_CHUNK_CHARS = 32_000;
const MAX_STAGGER_INDEX = 25;

const textEncoder = new TextEncoder();

function utf8ByteLength(value: string): number {
  return textEncoder.encode(value).length;
}

function getRequiredElement<T extends HTMLElement>(doc: Document, id: string): T {
  const el = doc.getElementById(id);
  if (!el) {
    throw new Error(`Missing required DOM element #${id}`);
  }
  return el as T;
}

function findSafeSliceEnd(text: string, matches: readonly Match[], targetEnd: number): number {
  if (targetEnd >= text.length) {
    return text.length;
  }
  let end = targetEnd;

  // Avoid splitting an active match span.
  for (const m of matches) {
    if (m.start < end && m.end > end) {
      end = m.end;
      break;
    }
    if (m.start >= end) break;
  }

  // Avoid splitting a UTF-16 surrogate pair.
  if (end > 0 && end < text.length) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end++;
    }
  }
  return Math.min(text.length, end);
}

/**
 * Mounts Blackout's interactive UI onto the provided Document and returns a teardown handle.
 */
export function initApp(
  doc: Document = document,
  client: SanitizeClient = createSanitizeClient(),
): () => void {
  const inputEl = getRequiredElement<HTMLTextAreaElement>(doc, "input");
  const reviewEl = getRequiredElement<HTMLDivElement>(doc, "review");
  const outputEl = getRequiredElement<HTMLDivElement>(doc, "output");
  const statsEl = getRequiredElement<HTMLUListElement>(doc, "stats");
  const totalCountEl = getRequiredElement<HTMLElement>(doc, "total-count");
  const keptCountEl = getRequiredElement<HTMLElement>(doc, "kept-count");
  const liveEl = getRequiredElement<HTMLElement>(doc, "live");
  const errorEl = getRequiredElement<HTMLElement>(doc, "error");
  const toggleBtn = getRequiredElement<HTMLButtonElement>(doc, "toggle");
  const copyBtn = getRequiredElement<HTMLButtonElement>(doc, "copy");
  const dlBtn = getRequiredElement<HTMLButtonElement>(doc, "dl");
  const dlMapBtn = getRequiredElement<HTMLButtonElement>(doc, "dlmap");
  const sampleBtn = getRequiredElement<HTMLButtonElement>(doc, "sample");
  const clearBtn = getRequiredElement<HTMLButtonElement>(doc, "clear");
  const fileInput = getRequiredElement<HTMLInputElement>(doc, "file");
  const mapEl = getRequiredElement<HTMLDetailsElement>(doc, "map");
  const mapTable = getRequiredElement<HTMLTableElement>(doc, "maptbl");
  const chunkBar = getRequiredElement<HTMLDivElement>(doc, "chunk-bar");
  const chunkStatus = getRequiredElement<HTMLElement>(doc, "chunk-status");
  const loadMoreBtn = getRequiredElement<HTMLButtonElement>(doc, "load-more");

  const modeInputs = Array.from(doc.querySelectorAll<HTMLInputElement>('input[name="mode"]'));

  let mode: RedactionMode =
    (modeInputs.find((r) => r.checked)?.value as RedactionMode | undefined) ?? "full";
  let format: DocumentFormat = "txt";
  let editing = true;
  const keep = new Set<number>();
  let activeResult: SanitizeResult | null = null;
  let activeText = "";
  let renderedEnd = 0;
  let renderedAnimIndex = 0;
  let activeMarkStart: number | null = null;
  let lastSanitizedKey = "";
  let debounceTimer: ReturnType<typeof setTimeout> | undefined;
  let copyResetTimer: ReturnType<typeof setTimeout> | undefined;
  let destroyed = false;

  function currentStateKey(): string {
    return `${format}|${mode}|${Array.from(keep).join(",")}|${inputEl.value}`;
  }

  function showError(message: string): void {
    errorEl.textContent = message;
    errorEl.hidden = false;
    liveEl.textContent = message;
  }

  function clearError(): void {
    errorEl.textContent = "";
    errorEl.hidden = true;
  }

  function setEditing(nextEditing: boolean): void {
    editing = nextEditing;
    inputEl.hidden = !nextEditing;
    reviewEl.hidden = nextEditing;
    toggleBtn.textContent = nextEditing ? "Review matches" : "Edit text";
    if (nextEditing) {
      inputEl.focus();
    }
  }

  function updateChunkBar(): void {
    if (!activeText || renderedEnd >= activeText.length) {
      chunkBar.hidden = true;
      chunkStatus.textContent = "";
      return;
    }
    const shownKb = Math.max(1, Math.round(renderedEnd / 1024));
    const totalKb = Math.max(1, Math.round(activeText.length / 1024));
    const pct = Math.min(99, Math.round((renderedEnd / activeText.length) * 100));
    chunkStatus.textContent = `Showing ${pct}% (${shownKb} KB / ${totalKb} KB) for smooth rendering`;
    chunkBar.hidden = false;
  }

  function buildDisplayRegistry(matches: readonly Match[]): PseudonymRegistry {
    const registry = new PseudonymRegistry();
    for (const m of matches) {
      if (!keep.has(m.start)) {
        registry.getLabel(m);
      }
    }
    return registry;
  }

  function renderSlice(
    text: string,
    matches: readonly Match[],
    startOffset: number,
    endOffset: number,
    fresh: boolean,
    registry: PseudonymRegistry,
  ): { revFrag: DocumentFragment; outFrag: DocumentFragment } {
    const revFrag = doc.createDocumentFragment();
    const outFrag = doc.createDocumentFragment();
    let pos = startOffset;

    for (const m of matches) {
      if (m.end <= startOffset) continue;
      if (m.start >= endOffset) break;

      const gap = text.slice(pos, m.start);
      if (gap) {
        revFrag.append(doc.createTextNode(gap));
        outFrag.append(doc.createTextNode(gap));
      }

      const meta = PII_META[m.type];
      const kept = keep.has(m.start);

      const mark = doc.createElement("mark");
      mark.setAttribute("role", "button");
      mark.dataset.start = String(m.start);
      mark.style.setProperty("--c", meta.color);
      mark.className = kept ? "keep" : "";
      const badgeText = kept ? "KEPT" : meta.label.toUpperCase();
      mark.setAttribute("aria-pressed", String(!kept));
      mark.setAttribute(
        "aria-label",
        `${m.text} ${badgeText}. ${kept ? "Kept visible" : "Will be redacted"}. Press Enter or Space to toggle, arrow keys to navigate matches.`,
      );
      mark.tabIndex = activeMarkStart === m.start ? 0 : -1;

      mark.append(doc.createTextNode(m.text));
      const small = doc.createElement("small");
      small.setAttribute("aria-hidden", "true");
      small.textContent = ` ${badgeText}`;
      mark.append(small);
      revFrag.append(mark);

      if (kept) {
        outFrag.append(doc.createTextNode(m.text));
      } else {
        const span = doc.createElement("span");
        span.className = `r${fresh ? " fresh" : ""}`;
        span.style.setProperty("--c", meta.color);
        span.style.setProperty("--i", String(Math.min(renderedAnimIndex++, MAX_STAGGER_INDEX)));
        span.textContent = formatReplacement(m, mode, registry);
        outFrag.append(span);
      }

      pos = m.end;
    }

    if (pos < endOffset) {
      const tail = text.slice(pos, endOffset);
      revFrag.append(doc.createTextNode(tail));
      outFrag.append(doc.createTextNode(tail));
    }

    return { revFrag, outFrag };
  }

  function ensureRovingTabIndex(): void {
    const marks = reviewEl.querySelectorAll<HTMLElement>("mark");
    if (marks.length === 0) {
      activeMarkStart = null;
      return;
    }
    let hasZero = false;
    for (const mark of marks) {
      if (activeMarkStart !== null && Number(mark.dataset.start) === activeMarkStart) {
        mark.tabIndex = 0;
        hasZero = true;
      } else {
        mark.tabIndex = -1;
      }
    }
    if (!hasZero && marks[0]) {
      marks[0].tabIndex = 0;
      activeMarkStart = Number(marks[0].dataset.start);
    }
  }

  function updateStats(counts: Record<PiiType, number>, keptCount: number): void {
    let total = 0;
    const ulFrag = doc.createDocumentFragment();

    for (const type of PII_TYPES) {
      const n = counts[type];
      total += n;

      const li = doc.createElement("li");
      const sw = doc.createElement("span");
      sw.className = "sw";
      sw.style.background = PII_META[type].color;
      const b = doc.createElement("b");
      b.textContent = String(n);
      li.append(sw, b, doc.createTextNode(PII_META[type].label));
      ulFrag.append(li);
    }

    statsEl.replaceChildren(ulFrag);
    totalCountEl.textContent = String(total);
    keptCountEl.textContent = `${keptCount} kept`;

    const summary = PII_TYPES.filter((t) => counts[t] > 0)
      .map((t) => `${counts[t]} ${PII_META[t].label}`)
      .join(", ");

    liveEl.textContent = summary
      ? `${total} items redacted. ${summary}.`
      : `${total} items redacted.`;
  }

  function updateMap(result: SanitizeResult | null): void {
    const entries = result?.pseudoMap ?? [];
    const show = mode === "pseudo" && entries.length > 0;
    mapEl.hidden = !show;
    dlMapBtn.hidden = !show;
    if (!show) {
      mapTable.replaceChildren();
      return;
    }

    const thead = doc.createElement("thead");
    const headRow = thead.insertRow();
    for (const heading of ["Pseudonym", "Original value"]) {
      const th = doc.createElement("th");
      th.textContent = heading;
      headRow.append(th);
    }

    const tbody = doc.createElement("tbody");
    for (const entry of entries) {
      const tr = tbody.insertRow();
      tr.insertCell().textContent = entry.label;
      tr.insertCell().textContent = entry.sample;
    }

    mapTable.replaceChildren(thead, tbody);
  }

  function clearResultsUi(): void {
    activeResult = null;
    activeText = "";
    lastSanitizedKey = "";
    renderedEnd = 0;
    renderedAnimIndex = 0;
    activeMarkStart = null;
    reviewEl.replaceChildren();
    outputEl.replaceChildren();
    updateStats(emptyCounts(), 0);
    liveEl.textContent = "";
    updateMap(null);
    updateChunkBar();
    dlBtn.disabled = true;
    copyBtn.disabled = true;
  }

  function renderResult(text: string, result: SanitizeResult, fresh: boolean): void {
    activeText = text;
    activeResult = result;
    renderedAnimIndex = 0;
    reviewEl.replaceChildren();
    outputEl.replaceChildren();

    if (!text) {
      clearResultsUi();
      return;
    }

    renderedEnd = findSafeSliceEnd(text, result.matches, RENDER_CHUNK_CHARS);
    if (activeMarkStart === null && result.matches[0]) {
      activeMarkStart = result.matches[0].start;
    }

    const displayRegistry = new PseudonymRegistry();
    const { revFrag, outFrag } = renderSlice(
      text,
      result.matches,
      0,
      renderedEnd,
      fresh,
      displayRegistry,
    );

    reviewEl.append(revFrag);
    outputEl.append(outFrag);
    ensureRovingTabIndex();

    updateStats(result.counts, result.keptCount);
    updateMap(result);
    updateChunkBar();

    dlBtn.disabled = false;
    copyBtn.disabled = false;
  }

  function appendNextChunk(): void {
    if (!activeResult || renderedEnd >= activeText.length) return;
    const prevEnd = renderedEnd;
    const nextEnd = findSafeSliceEnd(
      activeText,
      activeResult.matches,
      prevEnd + RENDER_CHUNK_CHARS,
    );
    if (nextEnd <= prevEnd) return;

    const displayRegistry = buildDisplayRegistry(
      activeResult.matches.filter((m) => m.end <= prevEnd),
    );
    const { revFrag, outFrag } = renderSlice(
      activeText,
      activeResult.matches,
      prevEnd,
      nextEnd,
      false,
      displayRegistry,
    );

    renderedEnd = nextEnd;
    reviewEl.append(revFrag);
    outputEl.append(outFrag);
    ensureRovingTabIndex();
    updateChunkBar();
  }

  async function runSanitize(fresh: boolean): Promise<void> {
    const text = inputEl.value;
    if (!text) {
      clearError();
      client.cancelPending();
      clearResultsUi();
      return;
    }

    if (utf8ByteLength(text) > MAX_BYTES) {
      client.cancelPending();
      clearResultsUi();
      showError("Input is over 2 MB. Trim the text or split the file and try again.");
      return;
    }

    clearError();
    const keyAtDispatch = currentStateKey();
    lastSanitizedKey = keyAtDispatch;
    const result = await client.sanitize({
      text,
      format,
      mode,
      keepKeys: Array.from(keep),
    });

    if (destroyed || !client.isLatest(result.requestId) || inputEl.value !== text) {
      return;
    }

    renderResult(text, result, fresh);
  }

  async function ensureLatestResult(): Promise<SanitizeResult | null> {
    clearTimeout(debounceTimer);
    if (!inputEl.value || utf8ByteLength(inputEl.value) > MAX_BYTES) {
      return null;
    }
    if (currentStateKey() !== lastSanitizedKey) {
      await runSanitize(false);
    }
    const latest = await client.flushLatest();
    if (!latest && inputEl.value) {
      await runSanitize(false);
      return activeResult;
    }
    return latest ?? activeResult;
  }

  function scheduleSanitize(fresh: boolean): void {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      void runSanitize(fresh);
    }, 120);
  }

  function toggleMatchAt(start: number, restoreFocus: boolean): void {
    if (keep.has(start)) {
      keep.delete(start);
    } else {
      keep.add(start);
    }
    activeMarkStart = start;

    void runSanitize(false).then(() => {
      if (!restoreFocus || destroyed) return;
      const target = Array.from(reviewEl.querySelectorAll<HTMLElement>("mark")).find(
        (el) => Number(el.dataset.start) === start,
      );
      target?.focus();
    });
  }

  function setDocumentText(text: string, nextFormat: DocumentFormat): void {
    if (utf8ByteLength(text) > MAX_BYTES) {
      showError("That file is over 2 MB. Split it and try again.");
      return;
    }
    clearError();
    inputEl.value = text;
    keep.clear();
    activeMarkStart = null;
    format = nextFormat;
    setEditing(false);
    void runSanitize(true);
  }

  function saveFile(name: string, content: string, mimeType: string): void {
    const a = doc.createElement("a");
    const url = URL.createObjectURL(new Blob([content], { type: mimeType }));
    a.href = url;
    a.download = name;
    doc.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // Event handlers
  const onSampleClick = (): void => {
    setDocumentText(SAMPLE_TEXT, "txt");
  };

  const onClearClick = (): void => {
    clearTimeout(debounceTimer);
    client.cancelPending();
    clearError();
    inputEl.value = "";
    keep.clear();
    format = "txt";
    clearResultsUi();
    liveEl.textContent = "Cleared input and sanitized output.";
    setEditing(true);
  };

  const onFileChange = (e: Event): void => {
    const target = e.target as HTMLInputElement;
    const file = target.files?.[0];
    if (!file) return;

    if (!/\.txt$|\.csv$/i.test(file.name)) {
      showError("Choose a .txt or .csv file.");
      target.value = "";
      return;
    }

    if (file.size > MAX_BYTES) {
      showError("That file is over 2 MB. Split it and try again.");
      target.value = "";
      return;
    }

    const nextFormat: DocumentFormat = file.name.toLowerCase().endsWith(".csv") ? "csv" : "txt";
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === "string" ? reader.result : "";
      setDocumentText(content, nextFormat);
    };
    reader.onerror = () => {
      showError("The file could not be read.");
    };
    reader.readAsText(file);
    target.value = "";
  };

  const onToggleClick = (): void => {
    setEditing(!editing);
  };

  const onInput = (): void => {
    keep.clear();
    activeMarkStart = null;
    if (utf8ByteLength(inputEl.value) > MAX_BYTES) {
      clearTimeout(debounceTimer);
      client.cancelPending();
      clearResultsUi();
      showError("Input is over 2 MB. Trim the text or split the file and try again.");
      return;
    }
    clearError();
    scheduleSanitize(false);
  };

  const onModeChange = (e: Event): void => {
    const radio = e.target as HTMLInputElement;
    mode = radio.value as RedactionMode;
    void runSanitize(true);
  };

  const onReviewClick = (e: Event): void => {
    const target = e.target as HTMLElement | null;
    const mark = target?.closest<HTMLElement>("mark");
    if (!mark || !reviewEl.contains(mark)) return;
    const start = Number(mark.dataset.start);
    if (!Number.isNaN(start)) {
      toggleMatchAt(start, true);
    }
  };

  const onReviewKeydown = (e: KeyboardEvent): void => {
    const target = e.target as HTMLElement | null;
    const mark = target?.closest<HTMLElement>("mark");
    if (!mark || !reviewEl.contains(mark)) return;

    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      const start = Number(mark.dataset.start);
      if (!Number.isNaN(start)) {
        toggleMatchAt(start, true);
      }
      return;
    }

    const marks = Array.from(reviewEl.querySelectorAll<HTMLElement>("mark"));
    const idx = marks.indexOf(mark);
    if (idx === -1) return;

    let nextIdx = -1;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      nextIdx = Math.min(marks.length - 1, idx + 1);
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      nextIdx = Math.max(0, idx - 1);
    } else if (e.key === "Home") {
      nextIdx = 0;
    } else if (e.key === "End") {
      nextIdx = marks.length - 1;
    }

    if (nextIdx !== -1 && nextIdx !== idx) {
      e.preventDefault();
      const nextMark = marks[nextIdx];
      if (!nextMark) return;
      mark.tabIndex = -1;
      nextMark.tabIndex = 0;
      activeMarkStart = Number(nextMark.dataset.start);
      nextMark.focus();
    }
  };

  const onScrollSync = (e: Event): void => {
    const el = e.currentTarget as HTMLElement;
    if (el.scrollTop + el.clientHeight >= el.scrollHeight - 250) {
      appendNextChunk();
    }
  };

  const onDownloadClick = async (): Promise<void> => {
    const latest = await ensureLatestResult();
    if (!latest || destroyed) return;
    saveFile(
      `sanitized.${format}`,
      latest.sanitized,
      format === "csv" ? "text/csv;charset=utf-8" : "text/plain;charset=utf-8",
    );
  };

  const onDownloadMapClick = async (): Promise<void> => {
    const latest = await ensureLatestResult();
    if (!latest || destroyed || latest.pseudoMap.length === 0) return;
    const rows = [
      ["label", "original"],
      ...latest.pseudoMap.map((entry) => [entry.label, entry.sample]),
    ];
    saveFile("mapping-key.csv", serializeCsv(rows, { neutralize: true }), "text/csv;charset=utf-8");
  };

  const onCopyClick = async (): Promise<void> => {
    const latest = await ensureLatestResult();
    if (!latest || destroyed) return;

    const text = latest.sanitized;
    try {
      await navigator.clipboard.writeText(text);
      copyBtn.textContent = "Copied";
    } catch {
      const area = doc.createElement("textarea");
      area.value = text;
      area.setAttribute("aria-label", "Sanitized text for manual copying");
      area.style.position = "fixed";
      area.style.opacity = "0";
      doc.body.append(area);
      area.select();
      const copied = typeof doc.execCommand === "function" && doc.execCommand("copy");
      copyBtn.textContent = copied ? "Copied" : "Copy unavailable";
      area.remove();
    }

    clearTimeout(copyResetTimer);
    copyResetTimer = setTimeout(() => {
      copyBtn.textContent = "Copy";
    }, 1500);
  };

  // Attach listeners
  sampleBtn.addEventListener("click", onSampleClick);
  clearBtn.addEventListener("click", onClearClick);
  fileInput.addEventListener("change", onFileChange);
  toggleBtn.addEventListener("click", onToggleClick);
  inputEl.addEventListener("input", onInput);
  for (const r of modeInputs) {
    r.addEventListener("change", onModeChange);
  }
  reviewEl.addEventListener("click", onReviewClick);
  reviewEl.addEventListener("keydown", onReviewKeydown);
  reviewEl.addEventListener("scroll", onScrollSync);
  outputEl.addEventListener("scroll", onScrollSync);
  loadMoreBtn.addEventListener("click", appendNextChunk);

  const onDlWrapper = (): void => {
    void onDownloadClick();
  };
  const onDlMapWrapper = (): void => {
    void onDownloadMapClick();
  };
  const onCopyWrapper = (): void => {
    void onCopyClick();
  };

  dlBtn.addEventListener("click", onDlWrapper);
  dlMapBtn.addEventListener("click", onDlMapWrapper);
  copyBtn.addEventListener("click", onCopyWrapper);

  // Initial empty state: #input visible by default, stats initialized to zero.
  setEditing(false); // ensure clean initial setup without stealing focus, then show #input
  editing = true;
  inputEl.hidden = false;
  reviewEl.hidden = true;
  toggleBtn.textContent = "Review matches";
  clearResultsUi();

  return () => {
    destroyed = true;
    clearTimeout(debounceTimer);
    clearTimeout(copyResetTimer);
    client.destroy();
    sampleBtn.removeEventListener("click", onSampleClick);
    clearBtn.removeEventListener("click", onClearClick);
    fileInput.removeEventListener("change", onFileChange);
    toggleBtn.removeEventListener("click", onToggleClick);
    inputEl.removeEventListener("input", onInput);
    for (const r of modeInputs) {
      r.removeEventListener("change", onModeChange);
    }
    reviewEl.removeEventListener("click", onReviewClick);
    reviewEl.removeEventListener("keydown", onReviewKeydown);
    reviewEl.removeEventListener("scroll", onScrollSync);
    outputEl.removeEventListener("scroll", onScrollSync);
    loadMoreBtn.removeEventListener("click", appendNextChunk);
    dlBtn.removeEventListener("click", onDlWrapper);
    dlMapBtn.removeEventListener("click", onDlMapWrapper);
    copyBtn.removeEventListener("click", onCopyWrapper);
  };
}
