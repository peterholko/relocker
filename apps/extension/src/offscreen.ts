import type { OffscreenMessage } from "./messages.js";

// The worker can't touch the clipboard, so it opens this document for a
// moment to clear a copied secret. Best effort: if something else was copied
// since, that is cleared too. It answers whether the copy command ran.

chrome.runtime.onMessage.addListener((message: OffscreenMessage, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || message?.target !== "offscreen" || message.type !== "clear-clipboard") {
    return false;
  }
  const field = document.createElement("textarea");
  field.value = " ";
  document.body.append(field);
  field.select();
  document.addEventListener(
    "copy",
    (event) => {
      event.clipboardData?.setData("text/plain", "");
      event.preventDefault();
    },
    { once: true }
  );
  const copied = document.execCommand("copy");
  field.remove();
  sendResponse(copied);
  return false;
});
