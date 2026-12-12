import type { Server } from 'node:http';

export type MtsExit = (code: number) => void;

/** Coordinates cancellation, bounded draining and best-effort key-buffer clearing. */
export function createMtsShutdown(
  server: Pick<Server, 'close'>,
  keyBuffers: readonly (Uint8Array | undefined)[],
  exit: MtsExit,
  controller: AbortController,
  drainTimeoutMs = 5_000,
): () => void {
  if (!Number.isSafeInteger(drainTimeoutMs) || drainTimeoutMs < 1 || drainTimeoutMs > 30_000) {
    throw new RangeError('The MTS shutdown drain timeout must be between 1 and 30000 milliseconds.');
  }
  let started = false;
  let finalized = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const finalize = () => {
    if (finalized) return;
    finalized = true;
    if (timer) clearTimeout(timer);
    for (const key of new Set(keyBuffers)) key?.fill(0);
    exit(0);
  };
  return () => {
    if (started) return;
    started = true;
    controller.abort();
    timer = setTimeout(finalize, drainTimeoutMs);
    server.close(finalize);
  };
}
