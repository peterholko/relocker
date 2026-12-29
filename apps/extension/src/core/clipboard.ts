import type { Store } from "./storage.js";

/**
 * Makes sure a secret the popup copies is cleared again, whatever happens to the popup.
 *
 * Only the popup can write the clipboard, and it can close at any moment: between writing and
 * saying so, for one. So the order is fixed. The popup asks to begin, the clearing is armed, and
 * only then does the popup write. Nothing after the write is needed for the secret to be cleared.
 *
 * Clearing is best effort. It replaces whatever the clipboard holds by then, something copied
 * since included: telling the two apart would need permission to read the clipboard, which is a
 * worse thing to have. A clipboard manager, or another device that shares the clipboard, may
 * already have its own copy.
 */
export interface ClipboardPorts {
  /** Memory that outlives the worker, and goes when the browser quits (`chrome.storage.session`). */
  store: Store;
  /** Arms the alarm for a full minute from now, in place of one already running. */
  arm(): Promise<void>;
  /** Stops the alarm. Says whether there was one. */
  disarm(): Promise<boolean>;
  armed(): Promise<boolean>;
  /** Empties the clipboard now. False, or a failure, when that didn't work. */
  clear(): Promise<boolean>;
}

/** A copy the popup has begun and not reported the end of. */
interface OpenCopy {
  id: string;
  /** Whether a secret copied before this one was still waiting to be cleared. */
  earlier: boolean;
  /** Whether the vault locked meanwhile. */
  locked: boolean;
}

const OPEN_COPY = "relocker.clipboard.copy";
const FAILED_CLEARS = "relocker.clipboard.failed";
/** After this many failures in a row it stops: by then whatever is there is likely something else. */
export const MAX_CLEAR_ATTEMPTS = 3;

/**
 * The popup's half: begin, write, report, in that order. Nothing is written if beginning fails. A
 * refused write is reported and thrown; a report that gets lost isn't an error, because the
 * clearing was armed before the write.
 */
export async function copySecret(steps: {
  begin(): Promise<string>;
  write(): Promise<void>;
  written(copy: string): Promise<unknown>;
  refused(copy: string): Promise<unknown>;
}): Promise<void> {
  const copy = await steps.begin();
  try {
    await steps.write();
  } catch (error) {
    await steps.refused(copy).catch(() => undefined);
    throw error;
  }
  await steps.written(copy).catch(() => undefined);
}

export class ClipboardGuard {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly ports: ClipboardPorts) {}

  /** Before a secret is written. Rejects if clearing couldn't be armed: then nothing may be written. */
  begin(): Promise<string> {
    return this.inTurn(async () => {
      const earlier = await this.ports.armed();
      await this.ports.arm();
      const copy: OpenCopy = { id: crypto.randomUUID(), earlier, locked: false };
      await this.ports.store.set({ [OPEN_COPY]: copy });
      await this.ports.store.remove([FAILED_CLEARS]);
      return copy.id;
    });
  }

  /** The secret was written: a full minute starts now, or none if the vault locked meanwhile. */
  written(id: string): Promise<void> {
    return this.inTurn(async () => {
      const copy = await this.open();
      // Another copy has begun since, or the alarm went off in between. This secret may be what
      // the clipboard holds, so it gets its minute either way.
      if (copy?.id !== id) return this.ports.arm();
      await this.ports.store.remove([OPEN_COPY]);
      if (copy.locked) await this.clearNow();
      else await this.ports.arm();
    });
  }

  /** Nothing was written. The alarm goes, unless an earlier secret is still waiting for it. */
  refused(id: string): Promise<void> {
    return this.inTurn(async () => {
      const copy = await this.open();
      if (copy?.id !== id) return;
      await this.ports.store.remove([OPEN_COPY]);
      if (!copy.earlier) await this.ports.disarm();
    });
  }

  /** Something that isn't a secret was written over whatever was there. */
  replaced(): Promise<void> {
    return this.inTurn(async () => {
      await this.ports.store.remove([OPEN_COPY, FAILED_CLEARS]);
      await this.ports.disarm();
    });
  }

  /**
   * The vault locked: what was copied goes now. A copy still under way may reach the clipboard
   * after this, so the alarm stays for it, and `written` clears at once.
   */
  locked(): Promise<void> {
    return this.inTurn(async () => {
      const copy = await this.open();
      if (!(await this.ports.disarm())) return;
      if (copy) {
        await this.ports.store.set({ [OPEN_COPY]: { ...copy, earlier: false, locked: true } satisfies OpenCopy });
        await this.ports.clear().catch(() => false);
        await this.ports.arm();
      } else {
        await this.clearNow();
      }
    });
  }

  /** The alarm went off. A copy that never reported its end is taken to have been made. */
  due(): Promise<void> {
    return this.inTurn(async () => {
      await this.ports.store.remove([OPEN_COPY]);
      await this.clearNow();
    });
  }

  /** Clears, or tries again in a minute, a few times at most. */
  private async clearNow(): Promise<void> {
    await this.ports.disarm();
    if (await this.ports.clear().catch(() => false)) {
      await this.ports.store.remove([FAILED_CLEARS]);
      return;
    }
    const failed = ((await this.ports.store.get<number>(FAILED_CLEARS)) ?? 0) + 1;
    if (failed >= MAX_CLEAR_ATTEMPTS) {
      await this.ports.store.remove([FAILED_CLEARS]);
      return;
    }
    await this.ports.store.set({ [FAILED_CLEARS]: failed });
    await this.ports.arm();
  }

  private open(): Promise<OpenCopy | undefined> {
    return this.ports.store.get<OpenCopy>(OPEN_COPY);
  }

  /** One at a time, in the order asked: a lock and a copy must not read each other half done. */
  private inTurn<T>(work: () => Promise<T>): Promise<T> {
    const result = this.queue.then(work, work);
    this.queue = result.catch(() => undefined);
    return result;
  }
}
