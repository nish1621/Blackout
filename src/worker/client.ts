import { processDocument } from "../core/pipeline";
import type { DocumentFormat, RedactionMode, SanitizeRequest, SanitizeResult } from "../core/types";

export interface SanitizeInput {
  text: string;
  format: DocumentFormat;
  mode: RedactionMode;
  keepKeys: number[];
}

export interface SanitizeClient {
  sanitize(input: SanitizeInput): Promise<SanitizeResult>;
  flushLatest(): Promise<SanitizeResult | null>;
  cancelPending(): void;
  isLatest(requestId: number): boolean;
  destroy(): void;
}

interface PendingJob {
  requestId: number;
  resolve: (result: SanitizeResult) => void;
  reject: (reason: unknown) => void;
}

/**
 * Runs PII sanitization off the main thread in a dedicated module Web Worker
 * with monotonic request IDs so stale responses are never applied.
 */
export function createSanitizeClient(): SanitizeClient {
  let nextRequestId = 0;
  let latestRequestId = 0;
  let latestResult: SanitizeResult | null = null;
  let activePromise: Promise<SanitizeResult> | null = null;

  const pending = new Map<number, PendingJob>();
  let worker: Worker | null = null;

  if (typeof Worker !== "undefined") {
    worker = new Worker(new URL("./sanitize.worker.ts", import.meta.url), {
      type: "module",
    });

    worker.addEventListener("message", (event: MessageEvent<SanitizeResult>) => {
      const result = event.data;
      const job = pending.get(result.requestId);
      if (!job) return;
      pending.delete(result.requestId);
      if (result.requestId === latestRequestId) {
        latestResult = result;
      }
      job.resolve(result);
    });

    worker.addEventListener("error", (event: ErrorEvent) => {
      const err = new Error(event.message || "Sanitization worker failed.");
      for (const job of pending.values()) {
        job.reject(err);
      }
      pending.clear();
    });
  }

  function sanitize(input: SanitizeInput): Promise<SanitizeResult> {
    const requestId = ++nextRequestId;
    latestRequestId = requestId;

    const payload: SanitizeRequest = {
      requestId,
      text: input.text,
      format: input.format,
      mode: input.mode,
      keepKeys: input.keepKeys,
    };

    const promise = new Promise<SanitizeResult>((resolve, reject) => {
      if (worker) {
        pending.set(requestId, { requestId, resolve, reject });
        worker.postMessage(payload);
      } else {
        queueMicrotask(() => {
          try {
            const result = processDocument(
              {
                text: payload.text,
                format: payload.format,
                mode: payload.mode,
                keepSet: new Set(payload.keepKeys),
              },
              requestId,
            );
            if (requestId === latestRequestId) {
              latestResult = result;
            }
            resolve(result);
          } catch (err) {
            reject(err instanceof Error ? err : new Error(String(err)));
          }
        });
      }
    });

    activePromise = promise;
    return promise;
  }

  async function flushLatest(): Promise<SanitizeResult | null> {
    if (activePromise) {
      const awaited = await activePromise;
      if (awaited.requestId === latestRequestId) {
        return awaited;
      }
    }
    return latestResult;
  }

  function cancelPending(): void {
    latestRequestId = ++nextRequestId;
    latestResult = null;
    activePromise = null;
  }

  function isLatest(requestId: number): boolean {
    return requestId === latestRequestId;
  }

  function destroy(): void {
    cancelPending();
    if (worker) {
      worker.terminate();
      worker = null;
    }
    pending.clear();
  }

  return {
    sanitize,
    flushLatest,
    cancelPending,
    isLatest,
    destroy,
  };
}
