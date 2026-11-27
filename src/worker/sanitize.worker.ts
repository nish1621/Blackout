import { processDocument } from "../core/pipeline";
import type { SanitizeRequest, SanitizeResult } from "../core/types";

interface WorkerScopeLike {
  addEventListener(type: "message", listener: (event: MessageEvent<SanitizeRequest>) => void): void;
  postMessage(message: SanitizeResult): void;
}

const workerScope = globalThis as unknown as WorkerScopeLike;

workerScope.addEventListener("message", (event: MessageEvent<SanitizeRequest>) => {
  const { requestId, text, format, mode, keepKeys } = event.data;
  const result = processDocument(
    {
      text,
      format,
      mode,
      keepSet: new Set(keepKeys),
    },
    requestId,
  );
  workerScope.postMessage(result);
});
