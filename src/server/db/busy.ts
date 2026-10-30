// @part A1 Active-mode foundation | author: writer-A1

/** @fix RA2-N1 | author: writer-A1 True for SQLITE_BUSY, SQLITE_BUSY_SNAPSHOT and friends ("database is locked"). */
export function isBusyError(error: unknown): boolean {
  const e = error as { code?: unknown; message?: unknown } | null;
  return (typeof e?.code === "string" && e.code.startsWith("SQLITE_BUSY")) || (typeof e?.message === "string" && /database is locked/i.test(e.message));
}

function sleepSync(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Runs a synchronous database operation and retries it, with a short bounded back-off (5, 10, 20, 40 ms), when SQLite reports
 * contention that `busy_timeout` does not cover (SQLITE_BUSY_SNAPSHOT) or that failed immediately. Any other error, and the
 * last busy error, is rethrown. The operation must be safe to repeat (one transaction that was rolled back).
 *
 * @fix RA3-n2 | author: writer-A1 better-sqlite3 is SYNCHRONOUS: every wait here, and the connection's `busy_timeout`
 * (5 s in openDatabase), blocks the event loop. So this function never adds to a long wait: it stops retrying once
 * `budgetMs` (default 1 s) has elapsed since the first attempt started, and a plain SQLITE_BUSY that already waited out
 * `busy_timeout` is therefore never retried (worst case: one busy_timeout, not attempts x busy_timeout).
 */
export function retryBusy<T>(operation: () => T, attempts = 5, budgetMs = 1_000): T {
  const startedAt = performance.now();
  for (let attempt = 1; ; attempt += 1) {
    try {
      return operation();
    } catch (error) {
      const wait = 5 * 2 ** (attempt - 1);
      if (attempt >= attempts || !isBusyError(error) || performance.now() - startedAt + wait > budgetMs) throw error;
      sleepSync(wait);
    }
  }
}
