import { beforeEach, describe, expect, it } from "vitest";

import { ClipboardGuard, MAX_CLEAR_ATTEMPTS, copySecret } from "../src/core/clipboard.js";
import { MemoryStore } from "../src/core/storage.js";

/**
 * A browser as far as copying goes: the clipboard, one alarm, and session storage, all of which
 * outlive the popup and the worker. Time moves only when a test says so.
 */
class FakeBrowser {
  clipboard = "";
  now = 0;
  alarmAt: number | null = null;
  clears = 0;
  clearing: "works" | "refused" | "throws" = "works";
  arming: "works" | "throws" = "works";
  readonly store = new MemoryStore();
  guard = this.startWorker();

  /** A new worker over the same browser, as after Chrome stopped the last one. */
  startWorker(): ClipboardGuard {
    this.guard = new ClipboardGuard({
      store: this.store,
      arm: async () => {
        if (this.arming === "throws") throw new Error("no alarms");
        this.alarmAt = this.now + 60;
      },
      disarm: async () => {
        const had = this.alarmAt !== null;
        this.alarmAt = null;
        return had;
      },
      armed: async () => this.alarmAt !== null,
      clear: async () => {
        this.clears += 1;
        if (this.clearing === "throws") throw new Error("no offscreen document");
        if (this.clearing === "refused") return false;
        this.clipboard = "";
        return true;
      }
    });
    return this.guard;
  }

  /** Lets time pass, and the alarm go off when it is due, each time in a worker of its own. */
  async pass(seconds: number): Promise<void> {
    const end = this.now + seconds;
    while (this.alarmAt !== null && this.alarmAt <= end) {
      this.now = this.alarmAt;
      this.alarmAt = null;
      await this.startWorker().due();
    }
    this.now = end;
  }
}

let browser: FakeBrowser;
beforeEach(() => {
  browser = new FakeBrowser();
});

describe("copying a secret", () => {
  it("clears it a minute after it was written", async () => {
    const copy = await browser.guard.begin();
    await browser.pass(5);
    browser.clipboard = "secret";
    await browser.guard.written(copy);
    await browser.pass(59);
    expect(browser.clipboard).toBe("secret");
    await browser.pass(1);
    expect(browser.clipboard).toBe("");
    expect(browser.alarmAt).toBeNull();
  });

  it("is armed before anything is written, and gives no leave to write if it can't be", async () => {
    await browser.guard.begin();
    expect(browser.alarmAt).toBe(60);
    browser = new FakeBrowser();
    browser.arming = "throws";
    await expect(browser.guard.begin()).rejects.toThrow("no alarms");
  });

  it("clears it when the popup closes right after writing, and the worker was stopped too", async () => {
    await browser.guard.begin();
    browser.clipboard = "secret";
    browser.startWorker();
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });

  it("still knows the copy after the worker was stopped in the middle of it", async () => {
    const copy = await browser.guard.begin();
    await browser.startWorker().locked();
    browser.clipboard = "secret";
    await browser.startWorker().written(copy);
    expect(browser.clipboard).toBe("");
  });

  it("leaves the clipboard alone when the browser refused the write", async () => {
    browser.clipboard = "the owner's own text";
    await browser.guard.refused(await browser.guard.begin());
    await browser.pass(600);
    expect(browser.clipboard).toBe("the owner's own text");
    expect(browser.clears).toBe(0);
  });

  it("goes on waiting for an earlier secret when a later write is refused", async () => {
    const first = await browser.guard.begin();
    browser.clipboard = "first secret";
    await browser.guard.written(first);
    await browser.pass(30);
    await browser.guard.refused(await browser.guard.begin());
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });

  it("gives each of two overlapping copies its clearing, whichever reports first", async () => {
    const first = await browser.guard.begin();
    const second = await browser.guard.begin();
    browser.clipboard = "second secret";
    await browser.guard.written(second);
    await browser.guard.refused(first);
    expect(browser.alarmAt).not.toBeNull();
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });

  it("stops waiting once something that isn't a secret replaced it", async () => {
    await browser.guard.written(await browser.guard.begin());
    browser.clipboard = "a username";
    await browser.guard.replaced();
    await browser.pass(600);
    expect(browser.clipboard).toBe("a username");
  });

  // The cost of not asking for permission to read the clipboard, written down so it stays known.
  it("also clears what the owner copied elsewhere within the minute", async () => {
    await browser.guard.written(await browser.guard.begin());
    browser.clipboard = "copied in another app";
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });
});

describe("the popup's side", () => {
  const steps = (over: Partial<Parameters<typeof copySecret>[0]> = {}) => ({
    begin: () => browser.guard.begin(),
    write: async () => {
      browser.clipboard = "secret";
    },
    written: (copy: string) => browser.guard.written(copy),
    refused: (copy: string) => browser.guard.refused(copy),
    ...over
  });

  it("writes only once the clearing is armed", async () => {
    let armedWhenWritten = false;
    await copySecret(steps({ write: async () => void (armedWhenWritten = browser.alarmAt !== null) }));
    expect(armedWhenWritten).toBe(true);
    browser = new FakeBrowser();
    browser.arming = "throws";
    await expect(copySecret(steps())).rejects.toThrow("no alarms");
    expect(browser.clipboard).toBe("");
  });

  it("says when the write was refused, and leaves nothing armed", async () => {
    await expect(copySecret(steps({ write: () => Promise.reject(new Error("not focused")) }))).rejects.toThrow("not focused");
    expect(browser.alarmAt).toBeNull();
  });

  it("clears the secret though the report was lost", async () => {
    await copySecret(steps({ written: () => Promise.reject(new Error("the worker didn't answer")) }));
    expect(browser.clipboard).toBe("secret");
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });
});

describe("locking", () => {
  it("clears a copied secret at once, once", async () => {
    const copy = await browser.guard.begin();
    browser.clipboard = "secret";
    await browser.guard.written(copy);
    await browser.guard.locked();
    expect(browser.clipboard).toBe("");
    browser.clipboard = "later";
    await browser.pass(600);
    expect(browser.clipboard).toBe("later");
  });

  it("does nothing to the clipboard when no secret was copied", async () => {
    browser.clipboard = "the owner's own text";
    await browser.guard.locked();
    expect(browser.clears).toBe(0);
  });

  it("clears a secret written just after the lock as soon as the popup says so", async () => {
    const copy = await browser.guard.begin();
    await browser.guard.locked();
    browser.clipboard = "secret";
    await browser.guard.written(copy);
    expect(browser.clipboard).toBe("");
    expect(browser.alarmAt).toBeNull();
  });

  it("clears it within the minute when the popup closed instead", async () => {
    await browser.guard.begin();
    await browser.guard.locked();
    browser.clipboard = "secret";
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });

  it("takes its turn when it arrives together with a copy", async () => {
    const begun = browser.guard.begin();
    const locked = browser.guard.locked();
    const copy = await begun;
    await locked;
    browser.clipboard = "secret";
    await browser.guard.written(copy);
    expect(browser.clipboard).toBe("");
  });
});

describe("a clear that fails", () => {
  it.each(["refused", "throws"] as const)("is tried again a minute later (%s)", async (how) => {
    await browser.guard.written(await browser.guard.begin());
    browser.clipboard = "secret";
    browser.clearing = how;
    await browser.pass(60);
    expect(browser.clipboard).toBe("secret");
    browser.clearing = "works";
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
    expect(browser.alarmAt).toBeNull();
  });

  it("is given up after a few tries, and a new copy starts the count again", async () => {
    browser.clearing = "refused";
    await browser.guard.written(await browser.guard.begin());
    await browser.pass(3600);
    expect(browser.clears).toBe(MAX_CLEAR_ATTEMPTS);
    expect(browser.alarmAt).toBeNull();
    await browser.guard.written(await browser.guard.begin());
    await browser.pass(3600);
    expect(browser.clears).toBe(2 * MAX_CLEAR_ATTEMPTS);
  });

  it("is tried again after a lock too", async () => {
    await browser.guard.written(await browser.guard.begin());
    browser.clipboard = "secret";
    browser.clearing = "throws";
    await browser.guard.locked();
    browser.clearing = "works";
    await browser.pass(60);
    expect(browser.clipboard).toBe("");
  });
});
