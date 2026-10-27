// @part W09 Provider rail, node drawer, timeline, command palette | author: writer-09

export type RetryResult = "ok" | "failed";

/** Runs a retry request and folds both sync throws and rejections into a result. */
export async function attemptRetry(retry: () => Promise<void>): Promise<RetryResult> {
  try {
    await retry();
    return "ok";
  } catch {
    return "failed";
  }
}
