import { useEffect } from "react";

// Guards an editor's unsaved changes. The app uses <BrowserRouter>, which
// can't block navigation itself, so the editor registers here: closing or
// reloading the tab asks the browser's own question, and the app's links and
// buttons that leave the page ask first (confirmLeave). The browser's Back
// button isn't guarded. Locking, including the idle lock, always wins.

let unsaved = false;

export function confirmLeave(): boolean {
  if (!unsaved) return true;
  const leave = window.confirm("Discard your unsaved changes?");
  if (leave) unsaved = false;
  return leave;
}

export function useUnsavedChanges(dirty: boolean): void {
  useEffect(() => {
    unsaved = dirty;
    if (!dirty) return;
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault();
    };
    window.addEventListener("beforeunload", warn);
    return () => {
      window.removeEventListener("beforeunload", warn);
      unsaved = false;
    };
  }, [dirty]);
}

/** After a save: the changes are kept, so leaving needs no question. */
export function clearUnsaved(): void {
  unsaved = false;
}
