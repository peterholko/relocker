import { afterEach, expect, it, vi } from "vitest";

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.resetModules();
});

it("clears a copied password when its clipboard write finishes after the vault locks", async () => {
  vi.useFakeTimers();
  let clipboard = "";
  let finishCopy: (() => void) | undefined;
  const writeText = vi.fn((value: string): Promise<void> => {
    if (value === "example password") {
      return new Promise((resolve) => {
        finishCopy = () => {
          clipboard = value;
          resolve();
        };
      });
    }
    clipboard = value;
    return Promise.resolve();
  });
  vi.stubGlobal("navigator", { clipboard: { writeText } });
  vi.stubGlobal("document", { hasFocus: () => true, addEventListener: vi.fn() });
  vi.stubGlobal("window", { addEventListener: vi.fn() });
  vi.resetModules();

  // Resolve at runtime so this Node test can stub browser globals without
  // pulling DOM declarations into the Worker-oriented test tsconfig.
  const browserModule = "../src/lib/browser.js";
  const { copySecret, clearCopiedSecretNow } = (await import(browserModule)) as {
    copySecret: (value: string) => Promise<void>;
    clearCopiedSecretNow: () => void;
  };
  const copying = copySecret("example password");
  expect(writeText).toHaveBeenCalledTimes(1);

  // VaultProvider calls this on every lock notification.
  clearCopiedSecretNow();
  expect(writeText).toHaveBeenCalledTimes(1);
  finishCopy?.();
  await copying;
  await Promise.resolve();

  expect(clipboard).toBe("");
  expect(writeText.mock.calls.map(([value]) => value)).toEqual(["example password", ""]);
  vi.advanceTimersByTime(60_000);
  expect(writeText).toHaveBeenCalledTimes(2);
});
