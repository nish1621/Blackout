// @vitest-environment jsdom
import axe from "axe-core";
import { afterEach, describe, expect, it } from "vitest";
import firebaseConfig from "../firebase.json";
import indexHtml from "../index.html?raw";
import { processDocument } from "../src/core/pipeline";
import type { SanitizeResult } from "../src/core/types";
import { initApp, MAX_BYTES } from "../src/ui/app";
import type { SanitizeClient, SanitizeInput } from "../src/worker/client";

function flushPromises(): Promise<void> {
  return new Promise((resolvePromise) => {
    setTimeout(resolvePromise, 0);
  });
}

function mountDom(customClient?: SanitizeClient) {
  const parsed = new DOMParser().parseFromString(indexHtml, "text/html");
  document.replaceChild(
    document.importNode(parsed.documentElement, true),
    document.documentElement,
  );
  const destroy = initApp(document, customClient);
  return { doc: document, destroy };
}

describe("UI, security, and accessibility (jsdom + axe)", () => {
  const cleanups: Array<() => void> = [];

  afterEach(() => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
  });

  it("enforces strict CSP directives in index.html meta tag", () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    const cspMeta = doc.querySelector('meta[http-equiv="Content-Security-Policy"]');
    const content = cspMeta?.getAttribute("content") ?? "";
    for (const directive of [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "worker-src 'self'",
      "connect-src 'none'",
      "img-src 'none'",
      "font-src 'none'",
      "form-action 'none'",
      "base-uri 'none'",
      "object-src 'none'",
      "frame-src 'none'",
    ]) {
      expect(content).toContain(directive);
    }
  });

  it("shows editable #input textarea by default when empty and hides #review", () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    const input = doc.getElementById("input") as HTMLTextAreaElement;
    const review = doc.getElementById("review") as HTMLDivElement;
    const toggle = doc.getElementById("toggle") as HTMLButtonElement;

    expect(input.hidden).toBe(false);
    expect(review.hidden).toBe(true);
    expect(toggle.textContent).toBe("Review matches");
    expect(review.getAttribute("role")).toBe("region");
    expect(review.getAttribute("aria-labelledby")).toBe("original-title");
    expect(doc.getElementById("output")?.getAttribute("role")).toBe("region");
    expect(doc.getElementById("output")?.getAttribute("aria-labelledby")).toBe("output-title");
  });

  it("renders XSS payloads purely as text nodes without executing or creating HTML elements", async () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    const input = doc.getElementById("input") as HTMLTextAreaElement;
    const payload =
      "Hello <img src=x onerror=alert(1)> <script>window.__xss=1</script> priya@example.com";
    input.value = payload;
    input.dispatchEvent(new Event("input", { bubbles: true }));

    await new Promise((r) => setTimeout(r, 160));
    await flushPromises();

    const review = doc.getElementById("review")!;
    const output = doc.getElementById("output")!;
    expect(review.querySelector("img")).toBeNull();
    expect(review.querySelector("script")).toBeNull();
    expect(output.querySelector("img")).toBeNull();
    expect(output.querySelector("script")).toBeNull();
    expect(output.textContent).toContain("<img src=x onerror=alert(1)>");
    expect(output.textContent).toContain("[REDACTED]");
  });

  it("shows visible role=alert error banner on invalid file type and oversized file or paste", () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    const errorEl = doc.getElementById("error")!;
    const fileInput = doc.getElementById("file") as HTMLInputElement;
    const input = doc.getElementById("input") as HTMLTextAreaElement;

    expect(errorEl.getAttribute("role")).toBe("alert");
    expect(errorEl.hidden).toBe(true);

    // Invalid extension
    const badFile = new File(["hello"], "evil.exe", { type: "application/octet-stream" });
    Object.defineProperty(fileInput, "files", { value: [badFile], configurable: true });
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    expect(errorEl.hidden).toBe(false);
    expect(errorEl.textContent).toContain(".txt or .csv");

    // Oversized file (> 2 MB)
    const bigFile = new File(["a"], "huge.txt", { type: "text/plain" });
    Object.defineProperty(bigFile, "size", { value: MAX_BYTES + 1 });
    Object.defineProperty(fileInput, "files", { value: [bigFile], configurable: true });
    fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    expect(errorEl.hidden).toBe(false);
    expect(errorEl.textContent).toContain("2 MB");

    // Oversized pasted text (> 2 MB)
    input.value = "x".repeat(MAX_BYTES + 10);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    expect(errorEl.hidden).toBe(false);
    expect(errorEl.textContent).toContain("2 MB");
  });

  it("supports sample load, roving tabindex keyboard navigation, toggling, and Clear reset", async () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    const sampleBtn = doc.getElementById("sample") as HTMLButtonElement;
    const clearBtn = doc.getElementById("clear") as HTMLButtonElement;
    const review = doc.getElementById("review")!;
    const totalCount = doc.getElementById("total-count")!;
    const keptCount = doc.getElementById("kept-count")!;
    const live = doc.getElementById("live")!;

    sampleBtn.click();
    await flushPromises();

    expect(review.hidden).toBe(false);
    expect(Number(totalCount.textContent)).toBe(10);
    expect(live.textContent).toContain("10 items redacted");

    const marks = Array.from(review.querySelectorAll<HTMLElement>("mark"));
    expect(marks.length).toBe(10);
    expect(marks[0]!.tabIndex).toBe(0);
    expect(marks[1]!.tabIndex).toBe(-1);

    // ArrowRight moves roving tabindex to second mark
    marks[0]!.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    expect(marks[0]!.tabIndex).toBe(-1);
    expect(marks[1]!.tabIndex).toBe(0);

    // Enter toggles second mark to KEPT
    marks[1]!.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    await flushPromises();

    expect(totalCount.textContent).toBe("9");
    expect(keptCount.textContent).toBe("1 kept");

    // Clear wipes input, output, counts, and restores edit mode
    clearBtn.click();
    expect((doc.getElementById("input") as HTMLTextAreaElement).value).toBe("");
    expect(totalCount.textContent).toBe("0");
    expect(keptCount.textContent).toBe("0 kept");
    expect(review.hidden).toBe(true);
    expect((doc.getElementById("input") as HTMLTextAreaElement).hidden).toBe(false);
  });

  it("renders large documents in chunks and ignores stale worker results", async () => {
    let resolveFirst: ((res: SanitizeResult) => void) | undefined;
    let calls = 0;

    const mockClient: SanitizeClient = {
      sanitize(input: SanitizeInput): Promise<SanitizeResult> {
        calls++;
        const id = calls;
        if (id === 1) {
          return new Promise((r) => {
            resolveFirst = r;
          });
        }
        return Promise.resolve(
          processDocument({ text: input.text, format: input.format, mode: input.mode }, id),
        );
      },
      flushLatest: () => Promise.resolve(null),
      cancelPending: () => {},
      isLatest: (id: number) => id === calls,
      destroy: () => {},
    };

    const { doc, destroy } = mountDom(mockClient);
    cleanups.push(destroy);

    const input = doc.getElementById("input") as HTMLTextAreaElement;
    // Trigger request 1 (slow)
    input.value = "old@example.com";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 150));

    // Trigger request 2 (fast)
    const largeText = `${"a".repeat(45_000)} new@example.com`;
    input.value = largeText;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await new Promise((r) => setTimeout(r, 150));
    await flushPromises();

    // Now resolve stale request 1 — UI must ignore it!
    resolveFirst?.(processDocument({ text: "old@example.com", format: "txt", mode: "full" }, 1));
    await flushPromises();

    const chunkBar = doc.getElementById("chunk-bar")!;
    const loadMore = doc.getElementById("load-more") as HTMLButtonElement;
    expect(chunkBar.hidden).toBe(false);
    expect(doc.getElementById("output")!.textContent).not.toContain("old@example.com");

    loadMore.click();
    expect(chunkBar.hidden).toBe(true);
    expect(doc.getElementById("output")!.textContent).toContain("[REDACTED]");
  });

  it("passes axe-core accessibility audit on populated workspace", async () => {
    const { doc, destroy } = mountDom();
    cleanups.push(destroy);

    (doc.getElementById("sample") as HTMLButtonElement).click();
    await flushPromises();

    // Switch to pseudonym mode so mapping table is also visible and audited.
    const pseudoRadio = doc.querySelector<HTMLInputElement>('input[name="mode"][value="pseudo"]')!;
    pseudoRadio.checked = true;
    pseudoRadio.dispatchEvent(new Event("change", { bubbles: true }));
    await flushPromises();

    const results = await axe.run(doc.documentElement, {
      rules: {
        // jsdom does not compute layout/color styles; real-browser Lighthouse checks contrast.
        "color-contrast": { enabled: false },
      },
    });
    expect(results.violations).toEqual([]);
  });

  it("configures Firebase Hosting with static dist output and strict security headers", () => {
    expect(firebaseConfig.hosting.public).toBe("dist");
    const rootHeaders =
      firebaseConfig.hosting.headers.find((h) => h.source === "**")?.headers ?? [];
    const headerMap = new Map(rootHeaders.map((h) => [h.key, h.value]));

    const csp = headerMap.get("Content-Security-Policy") ?? "";
    expect(csp).toContain("connect-src 'none'");
    expect(csp).toContain("worker-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(headerMap.get("X-Content-Type-Options")).toBe("nosniff");
    expect(headerMap.get("Referrer-Policy")).toBe("no-referrer");
  });
});
