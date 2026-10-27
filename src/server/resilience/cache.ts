// @part W01 Security core + HTTP resilience | author: writer-01

export interface ResponseCache {
  get(key: string): Promise<string | undefined>;
  set(key: string, value: string, ttlMs: number): Promise<void>;
}

export interface MemoryTtlCacheOptions {
  maxEntries?: number;
  /** Upper bound on the summed length of stored values (characters). */
  maxTotalChars?: number;
  now?: () => number;
}

interface Entry {
  value: string;
  expiresAt: number;
}

/** In-process TTL cache with LRU eviction, bounded by entry count and total size. */
export class MemoryTtlCache implements ResponseCache {
  private readonly entries = new Map<string, Entry>();
  private readonly maxEntries: number;
  private readonly maxTotalChars: number;
  private readonly now: () => number;
  private totalChars = 0;

  constructor(opts: MemoryTtlCacheOptions = {}) {
    this.maxEntries = opts.maxEntries ?? 1000;
    this.maxTotalChars = opts.maxTotalChars ?? 64 * 1024 * 1024;
    this.now = opts.now ?? Date.now;
    if (!Number.isInteger(this.maxEntries) || this.maxEntries < 1) throw new RangeError("maxEntries must be >= 1");
    if (!(this.maxTotalChars >= 1)) throw new RangeError("maxTotalChars must be >= 1");
  }

  get size(): number {
    return this.entries.size;
  }

  async get(key: string): Promise<string | undefined> {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= this.now()) {
      this.remove(key);
      return undefined;
    }
    // Refresh recency: Map iteration order is insertion order, so re-insert at the tail.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry.value;
  }

  async set(key: string, value: string, ttlMs: number): Promise<void> {
    this.remove(key);
    if (!(ttlMs > 0) || value.length > this.maxTotalChars) return;
    this.entries.set(key, { value, expiresAt: this.now() + ttlMs });
    this.totalChars += value.length;
    while (this.entries.size > this.maxEntries || this.totalChars > this.maxTotalChars) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.remove(oldest.value);
    }
  }

  private remove(key: string): void {
    const entry = this.entries.get(key);
    if (!entry) return;
    this.totalChars -= entry.value.length;
    this.entries.delete(key);
  }
}
