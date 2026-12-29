import { DEFAULT_PASSWORD_OPTIONS, generatePassphrase, generatePassword, type PasswordOptions } from "@relocker/crypto";

import { describeLastSync, fillsOfflineUntil } from "./core/last-sync.js";
import { copySecret } from "./core/clipboard.js";
import type { LoginSummary } from "./core/vault.js";
import type { PageContext, Reply, Request, Responses } from "./messages.js";

// The popup is only a view: every decision about keys, matching and filling
// is made in the service worker. Text goes in with textContent, never HTML.

type RequestOf<K extends Request["type"]> = Extract<Request, { type: K }>;

class PopupError extends Error {
  constructor(
    message: string,
    readonly code: string | undefined,
    readonly destinations: readonly string[] = []
  ) {
    super(message);
  }
}

async function send<K extends Request["type"]>(request: RequestOf<K>): Promise<Responses[K]> {
  const reply = (await chrome.runtime.sendMessage(request)) as Reply<Responses[K]> | undefined;
  if (!reply) {
    throw new PopupError("Relocker didn't answer. Close this and try again.", undefined);
  }
  if (!reply.ok) {
    throw new PopupError(reply.error, reply.code, reply.destinations);
  }
  return reply.value;
}

/**
 * Sends a fill or a copy, and asks about what only the owner can decide: one use of the cached
 * copy when the server can't be asked, and a form that sends to another website. Null when they
 * said no. An answer counts for this one fill.
 */
async function sendWithChoices<K extends "fill" | "fill-code" | "fill-generated" | "secret">(request: RequestOf<K>): Promise<Responses[K] | null> {
  let allowOffline = false;
  let allowDestinations: string[] = [];
  for (;;) {
    try {
      return await send({ ...request, ...(allowOffline ? { allowOffline } : {}), ...(allowDestinations.length ? { allowDestinations } : {}) } as RequestOf<K>);
    } catch (error) {
      if (!(error instanceof PopupError)) throw error;
      if (error.code === "OFFLINE_FILL_CONFIRM" && !allowOffline) {
        if (!confirm(`${error.message}\n\nUse the saved copy once?`)) return null;
        allowOffline = true;
      } else if (error.code === "OTHER_SITE_FORM" && error.destinations.length) {
        const remember = (request as Request).type === "fill-generated" ? "" : " To stop being asked, add it to the login's websites in Relocker.";
        if (!confirm(`${error.message}\n\nFill it only if you know that website belongs with this one.${remember}\n\nFill anyway?`)) return null;
        allowDestinations = [...allowDestinations, ...error.destinations];
      } else {
        throw error;
      }
    }
  }
}

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Partial<Record<string, string | boolean | ((event: Event) => void)>> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (typeof value === "function") {
      element.addEventListener(name.slice(2).toLowerCase(), value);
    } else if (value === true) {
      element.setAttribute(name, "");
    } else if (typeof value === "string") {
      element.setAttribute(name, value);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    element.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return element;
}

const app = document.getElementById("app")!;

// A popup can stay open while the idle alarm or the system screen lock removes the key in the
// worker. Its already-rendered passwords and generated history must disappear at that moment too.
chrome.storage.onChanged.addListener((changes, area) => {
  const key = area === "session" ? changes.loginsKey : undefined;
  if (key?.oldValue && !key.newValue) {
    app.replaceChildren();
    window.close();
  }
});

/** Raised each time a screen is asked for. One still waiting for the worker gives way to a later one. */
let screens = 0;

function show(...children: Child[]): void {
  app.replaceChildren(...children.filter((child): child is Node | string => Boolean(child)));
}

let helpCount = 0;
/** A heading or line with a "?" button beside it, which opens the longer explanation below. */
function withHelp(child: HTMLElement, text: string): HTMLElement {
  child.id = `help-about-${(helpCount += 1)}`;
  const help = h("p", { class: "help-text", hidden: true }, text);
  const button = h("button", { type: "button", class: "help-button", title: "Help", "aria-label": "Help", "aria-describedby": child.id, "aria-expanded": "false" }, "?");
  button.addEventListener("click", () => {
    help.hidden = !help.hidden;
    button.setAttribute("aria-expanded", String(!help.hidden));
  });
  return h("div", { class: "stack" }, h("div", { class: "with-help" }, child, button), help);
}

function errorLine(): HTMLParagraphElement {
  return h("p", { class: "error", role: "alert", hidden: true });
}

function setError(line: HTMLElement, error: unknown): void {
  line.textContent = error instanceof Error ? error.message : String(error);
  line.hidden = false;
  // The button that failed may be far down a long list.
  line.scrollIntoView({ block: "nearest" });
}

/** For a screen reader and the tooltip: which login a short button label is about. */
function named(button: HTMLButtonElement, name: string): HTMLButtonElement {
  button.title = name;
  button.setAttribute("aria-label", name);
  return button;
}

function header(origin: string, actions: Child[] = []): HTMLElement {
  const open = h("button", { type: "button", class: "link origin", title: "Open Relocker", onclick: () => void send({ type: "open", path: "/" }).then(() => window.close()) }, new URL(origin).host);
  return h("header", { class: "top" }, h("strong", { class: "brand", title: `Version ${chrome.runtime.getManifest().version_name ?? ""}` }, h("img", { src: "icons/icon-32.png", alt: "", width: "18", height: "18" }), "Relocker"), open, ...actions);
}

/** The page the popup was opened over, as the worker checked it, or null where Relocker can't fill. */
async function currentPage(): Promise<PageContext | null> {
  const tabId = await activeTabId();
  return tabId === null ? null : send({ type: "page", tabId }).catch(() => null);
}

function confirmInsecure(page: PageContext): boolean {
  return page.secure || confirm(`${page.host} doesn't use HTTPS, so what you fill could be seen on the network. Fill anyway?`);
}

// --- Generator ------------------------------------------------------------------------

type GeneratorMode = "password" | "passphrase";
const generatorState: { mode: GeneratorMode; options: PasswordOptions; words: number } = {
  mode: "password",
  options: { ...DEFAULT_PASSWORD_OPTIONS },
  words: 6
};

function generate(): string {
  try {
    return generatorState.mode === "password" ? generatePassword(generatorState.options) : generatePassphrase(generatorState.words);
  } catch {
    return "";
  }
}

/**
 * Makes passwords for new accounts. Works while locked; the ones copied or filled
 * are listed only while unlocked, and forgotten when Relocker locks.
 */
async function renderGenerator(status: Responses["status"], back: () => void, focusMode = false): Promise<void> {
  const mine = (screens += 1);
  const line = errorLine();
  const page = await currentPage();
  if (mine !== screens) return;
  const output = h("p", { class: "generated mono", "aria-live": "polite" });
  const recentList = h("ul", { class: "list" });
  const recent = h(
    "section",
    { class: "stack", hidden: true },
    h("h2", {}, "Recent"),
    h("p", { class: "muted" }, "Kept until Relocker locks."),
    recentList
  );
  let value = generate();
  output.textContent = value || "Choose at least one kind of character.";

  const refresh = () => {
    value = generate();
    output.textContent = value || "Choose at least one kind of character.";
  };
  const remember = async () => {
    await send({ type: "generated", value }).catch(() => undefined);
    await drawRecent();
  };
  const drawRecent = async () => {
    const history = status.unlocked ? await send({ type: "generated-history" }).catch(() => []) : [];
    recent.hidden = history.length === 0;
    recentList.replaceChildren(
      ...history.map((entry) => {
        const copy = h("button", { type: "button", class: "small" }, "Copy");
        copy.addEventListener("click", async () => {
          try {
            await copyGenerated(entry.value);
            flash(copy, "Copied");
          } catch (error) {
            setError(line, error);
          }
        });
        return h("li", { class: "login" }, h("span", { class: "mono sub" }, entry.value), h("div", { class: "actions" }, copy));
      })
    );
  };

  const mode = (which: GeneratorMode, label: string) => {
    const button = h("button", { type: "button", class: "small", "aria-pressed": String(generatorState.mode === which) }, label);
    button.addEventListener("click", () => {
      generatorState.mode = which;
      void renderGenerator(status, back, true);
    });
    return button;
  };
  const modes = [mode("password", "Password"), mode("passphrase", "Passphrase")];
  const options =
    generatorState.mode === "password"
      ? h(
          "div",
          { class: "stack" },
          numberField("Length", generatorState.options.length, 8, 64, (length) => {
            generatorState.options = { ...generatorState.options, length };
            refresh();
          }),
          h(
            "div",
            { class: "actions" },
            ...([
              ["lowercase", "a–z"],
              ["uppercase", "A–Z"],
              ["digits", "0–9"],
              ["symbols", "Symbols"],
              ["avoidAmbiguous", "No look-alikes"]
            ] as const).map(([key, label]) => {
              const box = h("input", { type: "checkbox" });
              box.checked = generatorState.options[key];
              box.addEventListener("change", () => {
                generatorState.options = { ...generatorState.options, [key]: box.checked };
                refresh();
              });
              return h("label", { class: "check" }, box, label);
            })
          )
        )
      : numberField("Words", generatorState.words, 4, 10, (words) => {
          generatorState.words = words;
          refresh();
        });

  const copy = h("button", { type: "button", class: "primary small" }, "Copy");
  copy.addEventListener("click", async () => {
    if (!value) return;
    try {
      await copyGenerated(value);
      flash(copy, "Copied");
      await remember();
    } catch (error) {
      setError(line, error);
    }
  });
  // The web app is where logins are saved. The password goes there by the clipboard, never in the address.
  // Not while locked: the web app opens locked too, and if unlocking it outlasts the minute the
  // clipboard keeps the password, only the Recent list still has it.
  const save = status.unlocked
    ? h("button", { type: "button", class: "link small" }, page ? `Copy and add a login for ${page.host}` : "Copy and add a login")
    : null;
  save?.addEventListener("click", async () => {
    if (!value) return;
    try {
      await copyGenerated(value);
      await remember();
      await send({ type: "open", path: "/new/login", ...(page ? { host: page.host } : {}) });
      window.close();
    } catch (error) {
      setError(line, error);
    }
  });
  const fill = page
    ? h("button", { type: "button", class: "small" }, "Fill as new password")
    : null;
  fill?.addEventListener("click", async () => {
    if (!value || !page || !confirmInsecure(page)) return;
    try {
      const result = await sendWithChoices({ type: "fill-generated", value, tabId: page.tabId, documentId: page.documentId, token: page.token, allowInsecure: !page.secure });
      if (!result) return;
      flash(fill, "Filled");
      await drawRecent();
    } catch (error) {
      setError(line, error);
    }
  });

  show(
    header(status.origin, [h("button", { type: "button", class: "small", onclick: back }, "Done")]),
    h("h2", {}, "Generator"),
    h("div", { class: "actions" }, ...modes),
    output,
    options,
    h(
      "div",
      { class: "actions" },
      h("button", { type: "button", class: "small", onclick: refresh }, "Regenerate"),
      copy,
      fill
    ),
    save,
    line,
    status.unlocked ? null : h("p", { class: "muted" }, "Relocker is locked, so passwords made here aren't kept. Unlock it first to save one."),
    withHelp(
      h("p", { class: "muted" }, "The clipboard is cleared after a minute."),
      "Anything else you copied since is cleared too. A clipboard manager, or a device that shares your clipboard, may keep its own copy."
    ),
    recent
  );
  if (focusMode) modes.find((button) => button.getAttribute("aria-pressed") === "true")?.focus();
  await drawRecent();
}

function numberField(label: string, value: number, min: number, max: number, onChange: (value: number) => void): HTMLElement {
  const input = h("input", { type: "number", min: String(min), max: String(max), value: String(value), "aria-label": label });
  input.addEventListener("input", () => {
    const next = Math.round(Number(input.value));
    if (next >= min && next <= max) onChange(next);
  });
  return h("label", { class: "field" }, h("span", {}, label), input);
}

async function render(): Promise<void> {
  const mine = (screens += 1);
  let status: Responses["status"];
  try {
    status = await send({ type: "status" });
    if (mine !== screens) return;
  } catch (error) {
    if (mine !== screens) return;
    const line = errorLine();
    setError(line, error);
    show(line);
    return;
  }
  const notice = status.notice
    ? h(
        "p",
        { class: "notice" },
        status.notice,
        " ",
        h("button", { type: "button", class: "link", onclick: () => void send({ type: "dismiss-notice" }).then(render) }, "OK")
      )
    : null;
  if (!status.linked) {
    renderLink(status.origin, notice);
  } else if (status.problem === "replaced") {
    renderReplaced(status.origin);
  } else if (!status.unlocked) {
    renderUnlock(status, notice);
  } else {
    await renderVault(status, mine);
  }
}

function linkButton(label: string, line: HTMLElement): HTMLButtonElement {
  const button = h("button", { type: "button", class: "primary" }, label);
  button.addEventListener("click", async () => {
    button.disabled = true;
    button.textContent = "Waiting for approval…";
    try {
      await send({ type: "link" });
      await render();
    } catch (error) {
      setError(line, error);
      button.disabled = false;
      button.textContent = label;
    }
  });
  return button;
}

function renderLink(origin: string, notice: Child): void {
  const line = errorLine();
  show(
    header(origin),
    notice,
    withHelp(
      h("p", {}, "Approve the link in the window that opens."),
      "You approve it in Relocker, which may ask you to sign in or enter a code. This browser then gets only your logins, encrypted, and unlocks them here."
    ),
    linkButton("Link this browser", line),
    line
  );
}

/** Whether the worker refuses every fill, and every copied password or code, until a sync is clean. */
function paused(status: Responses["status"]): boolean {
  return status.syncIncomplete || status.warnings.length > 0;
}

/** The link stopped working, but the copy already here may still do for a while. */
function linkProblem(status: Responses["status"], line: HTMLElement): HTMLElement | null {
  if (status.problem !== "expired" && status.problem !== "unknown") return null;
  const what = status.problem === "expired" ? "This browser's link expired" : "Relocker no longer recognizes this browser";
  const until = paused(status) ? null : fillsOfflineUntil(status.lastSyncAt, Date.now());
  const text = until
    ? `${what}, so it gets no new changes. It can still fill and copy until ${until.toLocaleDateString(undefined, { month: "long", day: "numeric" })}, asking each time.`
    : // Linking again doesn't end a warning, which has its own notice.
      `${what}. ${status.warnings.length ? "It gets no new changes." : "Link it again to fill and copy."}`;
  return h("div", { class: "notice stack" }, h("p", {}, text), linkButton("Link again", line));
}

function renderReplaced(origin: string): void {
  show(
    header(origin),
    h("p", { class: "notice" }, "The vault on the server was replaced. Forget this browser's copy, then link it again."),
    h("button", { type: "button", class: "primary", onclick: () => void send({ type: "forget" }).then(render) }, "Forget this browser")
  );
}

function renderUnlock(status: Responses["status"], notice: Child): void {
  const line = errorLine();
  // Shown the first time, and whenever the stored Secret Key stops working (it was replaced on the web).
  const secretKey = h("input", { class: "mono", placeholder: "RLSK-…", autocomplete: "off", spellcheck: "false", "aria-label": "Secret Key" });
  const secretKeyField = h("label", { class: "field", hidden: status.hasSecretKey }, h("span", {}, status.hasSecretKey ? "Secret Key (only if it changed)" : "Secret Key (first time only)"), secretKey);
  const password = h("input", { type: "password", autocomplete: "off", "aria-label": "Master password" });
  const submit = h("button", { type: "submit", class: "primary" }, "Unlock");
  const form = h(
    "form",
    { class: "stack" },
    secretKeyField,
    h("label", { class: "field" }, h("span", {}, "Master password"), password),
    submit,
    line
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!password.value) return;
    submit.disabled = true;
    submit.textContent = "Unlocking…";
    line.hidden = true;
    try {
      await send({ type: "unlock", masterPassword: password.value, ...(secretKey.value ? { secretKey: secretKey.value } : {}) });
      password.value = "";
      await render();
    } catch (error) {
      setError(line, error);
      if (error instanceof PopupError && error.code === "WRONG_PASSWORD" && secretKeyField.hidden) {
        line.textContent = "The master password is wrong, or your Secret Key changed. If it did, enter the new one.";
        secretKeyField.hidden = false;
      }
      submit.disabled = false;
      submit.textContent = "Unlock";
      password.select();
    }
  });
  show(
    header(status.origin, [h("button", { type: "button", class: "small", onclick: () => void renderGenerator(status, () => void render()) }, "Generator")]),
    notice,
    linkProblem(status, line),
    form,
    h("button", { type: "button", class: "link small", onclick: () => confirmForget() }, "Forget this browser")
  );
  (status.hasSecretKey ? password : secretKey).focus();
}

function confirmForget(): void {
  if (confirm("Delete this browser's copy of your logins and its link? Unlink it under Devices in Relocker too.")) {
    void send({ type: "forget" }).then(render);
  }
}

async function activeTabId(): Promise<number | null> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.id ?? null;
}

const flashing = new WeakMap<HTMLButtonElement, () => void>();

/** Says something on a button for a moment. The button keeps its width, so the ones beside it stay put. */
function flash(button: HTMLButtonElement, text: string): void {
  flashing.get(button)?.();
  const original = button.textContent;
  button.style.width = `${button.getBoundingClientRect().width}px`;
  button.classList.add("flashed");
  button.textContent = text;
  const restore = () => {
    clearTimeout(timer);
    flashing.delete(button);
    button.textContent = original;
    button.classList.remove("flashed");
    button.style.width = "";
  };
  const timer = setTimeout(restore, 1500);
  flashing.set(button, restore);
}

/** A generated password never came from the worker, so the worker is asked before it is written. */
function copyGenerated(value: string): Promise<void> {
  return copySecret({
    begin: async () => (await send({ type: "copy-generated" })).copy,
    write: () => navigator.clipboard.writeText(value),
    written: (copy) => send({ type: "copied-generated", copy }),
    refused: (copy) => send({ type: "copy-refused", copy })
  });
}

type CopyField = "username" | "password" | "totp";

/** What a login's row needs from the screen it's on. */
interface RowContext {
  page: PageContext | null;
  line: HTMLElement;
  copied: (field: CopyField) => void;
}

function copyButton(login: LoginSummary, field: CopyField, label: string, { line, copied }: RowContext): HTMLButtonElement {
  const button = named(h("button", { type: "button", class: "small" }, label), `Copy ${field === "totp" ? "code" : field} for ${login.title}`);
  button.addEventListener("click", async () => {
    try {
      const secret = await sendWithChoices({ type: "secret", itemId: login.id, field });
      if (!secret) return;
      const { value, copy } = secret;
      if (copy) {
        // The worker armed the clearing before it handed the secret over.
        await copySecret({
          begin: async () => copy,
          write: () => navigator.clipboard.writeText(value),
          written: () => send({ type: "copied", itemId: login.id, field, copy }),
          refused: () => send({ type: "copy-refused", copy })
        });
      } else {
        await navigator.clipboard.writeText(value);
        await send({ type: "copied", itemId: login.id, field });
      }
      flash(button, "Copied");
      copied(field);
    } catch (error) {
      setError(line, error);
    }
  });
  return button;
}

/** The website a login is saved for, and how many more there are. */
function savedFor(login: LoginSummary): string {
  const [first, ...more] = login.hosts;
  return first ? `${first.host}${more.length ? ` +${more.length}` : ""}` : "";
}

/** Fill is offered only for a login that matched the page. A search result also says which website it's for. */
function loginRow(login: LoginSummary, context: RowContext, inSearch = false): HTMLElement {
  const { page, line } = context;
  const actions: HTMLButtonElement[] = [];
  if (page && login.match) {
    const fill = named(
      h("button", { type: "button", class: "small primary" }, page.secure ? "Fill" : "Fill (no HTTPS)"),
      page.secure ? `Fill ${login.title}` : `Fill (no HTTPS): ${login.title}`
    );
    fill.addEventListener("click", async () => {
      if (!confirmInsecure(page)) return;
      try {
        const result = await sendWithChoices({ type: "fill", itemId: login.id, tabId: page.tabId, documentId: page.documentId, token: page.token, allowInsecure: !page.secure });
        if (!result) return;
        window.close();
      } catch (error) {
        setError(line, error);
      }
    });
    actions.push(fill);
    if (login.hasTotp) {
      const code = named(h("button", { type: "button", class: "small" }, "Fill code"), `Fill code for ${login.title}`);
      code.addEventListener("click", async () => {
        if (!confirmInsecure(page)) return;
        try {
          const result = await sendWithChoices({ type: "fill-code", itemId: login.id, tabId: page.tabId, documentId: page.documentId, token: page.token, allowInsecure: !page.secure });
          if (!result) return;
          window.close();
        } catch (error) {
          setError(line, error);
        }
      });
      actions.push(code);
    }
  }
  if (login.username) actions.push(copyButton(login, "username", "User", context));
  actions.push(copyButton(login, "password", "Password", context));
  if (login.hasTotp) actions.push(copyButton(login, "totp", "Code", context));
  const about = inSearch ? [login.username, savedFor(login)].filter(Boolean).join(" · ") : login.username || savedFor(login);
  return h(
    "li",
    { class: "login" },
    h("div", { class: "login-text" }, h("span", { class: "title" }, login.title), h("span", { class: "sub" }, about)),
    h("div", { class: "actions" }, ...actions)
  );
}

const MAX_RESULTS = 30;

async function renderVault(status: Responses["status"], mine: number): Promise<void> {
  const line = errorLine();
  const page = await currentPage();
  if (mine !== screens) return;
  const lock = h("button", { type: "button", class: "small", onclick: () => void send({ type: "lock" }).then(render) }, "Lock");
  const generator = h("button", { type: "button", class: "small", onclick: () => void renderGenerator(status, () => void render()) }, "Generator");
  // Chrome only reads logins; new ones are added in the web app, with just this site's host filled in.
  const addLogin = page
    ? h("button", { type: "button", class: "link small", onclick: () => void send({ type: "open", path: "/new/login", host: page.host }).then(() => window.close()) }, `Add a login for ${page.host}`)
    : null;
  const search = h("input", { type: "search", placeholder: "Search all logins", "aria-label": "Search all logins", autocomplete: "off" });
  const results = h("section", { class: "stack", hidden: true });
  let all: LoginSummary[] | null = null;

  // How old this browser's copy is: offline, or behind a firewall, it fills from what it last got.
  // Above it, for as long as it's true, what was just copied. A screen reader reads both as they change.
  const synced = h("p");
  const copiedNote = h("p", { class: "muted" });
  const footer = h("div", { class: "stack", "aria-live": "polite" }, synced);
  let noteTimer: ReturnType<typeof setTimeout> | undefined;
  const copied = (field: CopyField) => {
    copiedNote.textContent = field === "username" ? "Username copied." : `${field === "password" ? "Password" : "Code"} copied. The clipboard clears in a minute.`;
    footer.prepend(copiedNote);
    clearTimeout(noteTimer);
    noteTimer = setTimeout(() => copiedNote.remove(), field === "username" ? 5_000 : 60_000);
  };
  const context: RowContext = { page, line, copied };

  // Always above a Fill button, in the results too: the page being filled, which may not be the
  // website the login names. A login for a whole domain also matches a subdomain someone else runs.
  const pageHeading = (over: PageContext) => [
    h("h2", {}, `On ${over.defaultPort ? over.host : new URL(over.origin).host}`),
    over.secure ? null : h("p", { class: "warning" }, "This page doesn't use HTTPS.")
  ];
  const pageSection = page
    ? h(
        "section",
        { class: "stack" },
        ...pageHeading(page),
        page.matches.length
          ? h("ul", { class: "list" }, ...page.matches.map((login) => loginRow(login, context)))
          : h("p", { class: "muted" }, "No logins for this site."),
        addLogin
      )
    : h("p", { class: "muted" }, "Relocker can't fill this page. Search to copy a login.");

  // The page's own logins keep their Fill button when a search finds them, and come first.
  const here = new Map((page?.matches ?? []).map((login) => [login.id, login.match]));
  const words = () => search.value.toLowerCase().split(/\s+/u).filter(Boolean);
  const drawResults = async () => {
    pageSection.hidden = words().length > 0;
    results.hidden = !pageSection.hidden;
    if (!words().length) {
      results.replaceChildren();
      return;
    }
    try {
      all ??= await send({ type: "logins" });
    } catch (error) {
      results.replaceChildren();
      setError(line, error);
      return;
    }
    // Read again: more may have been typed, or all of it cleared, while the worker answered.
    const typed = words();
    if (!typed.length) return;
    const found = all
      .filter((login) => {
        const text = `${login.title} ${login.username} ${login.hosts.map((rule) => rule.host).join(" ")}`.toLowerCase();
        return typed.every((word) => text.includes(word));
      })
      .sort((left, right) => Number(here.has(right.id)) - Number(here.has(left.id)));
    const shown = found.slice(0, MAX_RESULTS);
    const list = (logins: LoginSummary[]) =>
      h(
        "ul",
        { class: "list" },
        ...logins.map((login) => {
          const match = here.get(login.id);
          return loginRow(match ? { ...login, match } : login, context, true);
        })
      );
    const onPage = shown.filter((login) => here.has(login.id));
    const others = shown.filter((login) => !here.has(login.id));
    const sections: Child[] = [];
    if (page && onPage.length) sections.push(...pageHeading(page), list(onPage));
    if (onPage.length && others.length) sections.push(h("h2", {}, "Other logins"));
    if (others.length) sections.push(list(others));
    if (!found.length) sections.push(h("p", { class: "muted" }, "No logins match. Other items, such as API keys, are in the web app."));
    if (found.length > MAX_RESULTS) sections.push(h("p", { class: "muted" }, `First ${MAX_RESULTS} of ${found.length}. Type more to narrow it down.`));
    results.replaceChildren(...sections.filter((part): part is Node => Boolean(part)));
  };
  search.addEventListener("input", () => {
    line.hidden = true;
    void drawResults();
  });

  // Some warnings outlast any sync: they end only by forgetting this browser and linking it again.
  const warnings = paused(status)
    ? h(
        "div",
        { class: "warning" },
        ...status.warnings.map((warning) => h("p", {}, warning)),
        h("p", {}, `Filling and copying are paused until ${status.warnings.length ? "this is resolved" : "a full sync finishes"}.`)
      )
    : null;
  const showSynced = (lastSyncAt: string | null) => {
    const { text, stale } = describeLastSync(lastSyncAt, Date.now());
    synced.textContent = text;
    synced.className = stale ? "warning" : "muted";
  };
  showSynced(status.lastSyncAt);
  let pressed = false;
  const logins = h("div", { class: "stack", onclick: () => (pressed = true) }, pageSection, results);
  show(header(status.origin, [generator, lock]), linkProblem(status, line), warnings, search, line, logins, footer);
  search.focus();

  // Pick up changes in the background; redraw if anything arrived. Never over another screen, such as
  // the generator with a password nobody has copied yet, nor under a button whose answer is still to come.
  const before = status.itemCount;
  void send({ type: "sync" })
    .catch(() => undefined)
    .then(() => send({ type: "status" }))
    .then((fresh) => {
      showSynced(fresh.lastSyncAt);
      all = null;
      if (mine !== screens || pressed) return;
      if (search.value) {
        // Not while the keyboard is on a result: redrawing would take its place away.
        if (!results.contains(document.activeElement)) void drawResults();
      } else if (fresh.problem !== status.problem || fresh.itemCount !== before || fresh.syncIncomplete !== status.syncIncomplete || fresh.warnings.join("\n") !== status.warnings.join("\n")) void render();
    })
    .catch(() => undefined);
}

void render();
