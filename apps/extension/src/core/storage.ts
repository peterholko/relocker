/**
 * A key-value store holding JSON values. In the extension these are
 * `chrome.storage.local` (persistent) and `chrome.storage.session` (memory,
 * cleared when the browser quits); tests use `MemoryStore`.
 */
export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  set(values: Record<string, unknown>): Promise<void>;
  remove(keys: string[]): Promise<void>;
  clear(): Promise<void>;
}

export class MemoryStore implements Store {
  readonly data = new Map<string, unknown>();

  async get<T>(key: string): Promise<T | undefined> {
    const value = this.data.get(key);
    // Round-trip through JSON, as chrome.storage does, so tests can't lean on shared references.
    return value === undefined ? undefined : (JSON.parse(JSON.stringify(value)) as T);
  }

  async set(values: Record<string, unknown>): Promise<void> {
    for (const [key, value] of Object.entries(values)) {
      this.data.set(key, JSON.parse(JSON.stringify(value)));
    }
  }

  async remove(keys: string[]): Promise<void> {
    for (const key of keys) {
      this.data.delete(key);
    }
  }

  async clear(): Promise<void> {
    this.data.clear();
  }
}
