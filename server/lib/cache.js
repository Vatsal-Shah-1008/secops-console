export class MemoryCache {
  constructor() {
    this.store = new Map();
  }

  get(key) {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt !== null && Date.now() > entry.expiresAt) {
      this.store.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key, value, ttlMs = 3600000) {
    const expiresAt = ttlMs === null ? null : Date.now() + ttlMs;
    this.store.set(key, { value, expiresAt });
    return value;
  }

  clear() {
    this.store.clear();
  }
}

export const sharedCache = new MemoryCache();
