// Functions injected into a page with chrome.scripting.executeScript, only on
// a click in the popup. Chrome serializes them with toString(), so each must
// be self-contained: no imports and no references outside its own body.
//
// They run in the extension's isolated world, which belongs to one document: a
// global set there by one injection is seen by the next one into the same
// document, never by the page's own scripts, and never by another document.

export interface FillResult {
  ok: boolean;
  usernameFilled: boolean;
  passwordFilled: boolean;
  reason?: "page_changed" | "no_fields" | "other_site";
  /** With `other_site`: the websites the form sends to, for the owner to approve by name. */
  destinations?: string[];
}

export interface TextFillResult {
  ok: boolean;
  filled: number;
  reason?: "page_changed" | "no_fields" | "other_site";
  /** As in FillResult. */
  destinations?: string[];
}

export interface ProbeResult {
  /** The address the page reports, to check against the tab's. */
  href: string;
  /** The document's real origin: "null" for one the site sandboxed, whatever its URL says. */
  origin: string;
  /** This document's mark, which every fill must find again (see probePage). */
  token: string;
}

/**
 * Reports the page's address and real origin, and marks this document with a
 * token the worker made. Chrome may run a fill sent to an old document ID in
 * the page that replaced it (when the old one is in the back/forward cache);
 * the new document has no mark, so the fill goes nowhere. A document keeps
 * the mark it got first, so a second popup over it gets the same one.
 */
export function probePage(token: string): ProbeResult {
  // A symbol, so no element the page names can stand in for it.
  const key = Symbol.for("relocker.document");
  const marked = globalThis as unknown as Record<symbol, unknown>;
  if (typeof marked[key] !== "string") {
    marked[key] = token;
  }
  return { href: location.href, origin: self.origin, token: marked[key] as string };
}

/**
 * Fills the first visible login form in this document. Runs in the
 * extension's isolated world; the page's scripts can't see these values
 * until they're in the fields.
 *
 * A form that sends to another website is filled only if that website is in
 * `allowed`: a hostname, or `.example.com` for the subdomains of one. Otherwise
 * nothing is filled and the result names the websites, so the owner can be asked.
 */
export function fillLogin(expectedOrigin: string, token: string, username: string, password: string, allowed: string[]): FillResult {
  // The document the popup checked, with the origin it checked: not a page that replaced it, nor one the site sandboxed.
  if ((globalThis as unknown as Record<symbol, unknown>)[Symbol.for("relocker.document")] !== token || self.origin !== expectedOrigin || location.origin !== expectedOrigin) {
    return { ok: false, usernameFilled: false, passwordFilled: false, reason: "page_changed" };
  }
  const queryAll = <T extends Element>(selector: string): T[] =>
    Array.from(Document.prototype.querySelectorAll.call(document, selector) as NodeListOf<T>);
  const topElement = (x: number, y: number): Element | null => Document.prototype.elementFromPoint.call(document, x, y);
  // Only a field the person can see: shown and not nearly transparent (nor any ancestor),
  // big enough to type in, on the screen, and not covered by something else.
  const usable = (element: HTMLInputElement): boolean => {
    if (element.disabled || element.readOnly) return false;
    if (!element.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let combinedOpacity = 1;
    for (let node: Element | null = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      const opacity = Number.parseFloat(style.opacity);
      if (!Number.isFinite(opacity) || opacity < 0.1) return false;
      combinedOpacity *= opacity;
      if (style.filter && style.filter !== "none") {
        const filter = style.filter;
        const opener = /opacity\s*\(/giu;
        let match: RegExpExecArray | null;
        while ((match = opener.exec(filter)) !== null) {
          const start = match.index + match[0].length;
          const end = filter.indexOf(")", start);
          if (end === -1) return false;
          const raw = filter.slice(start, end).trim();
          const parsed = /^(?:\d+(?:\.\d+)?|\.\d+)(%?)$/u.exec(raw);
          if (!parsed) return false;
          const num = Number.parseFloat(raw);
          const factor = parsed[1] === "%" ? num / 100 : num;
          if (!Number.isFinite(factor) || factor < 0.1) return false;
          combinedOpacity *= Math.min(1, factor);
        }
      }
      if (combinedOpacity < 0.1) return false;
    }
    const box = element.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    // On the screen and not covered: at one of a few points across it, what's on top is the
    // field or its own label (elementFromPoint finds nothing off the screen).
    const y = box.top + box.height / 2;
    return [0.25, 0.5, 0.75].some((share) => {
      const top = topElement(box.left + box.width * share, y);
      return top === element || Array.from(element.labels ?? []).some((label) => label.contains(top));
    });
  };
  const formGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;
  const buttonFormGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "form")?.get;
  const buttonTypeGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "type")?.get;
  const inputTypeGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type")?.get;
  const formActionGetter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")?.get;
  const buttonFormActionGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "formAction")?.get;
  const inputFormActionGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "formAction")?.get;
  const baseUriGetter = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
  const getAttr = Element.prototype.getAttribute;
  const hasAttr = Element.prototype.hasAttribute;
  const isInsecureDestination = (resolved: string | undefined, raw: string | null, base: string): boolean => {
    const check = (value: string, relativeBase?: string): boolean => {
      try {
        const protocol = (relativeBase ? new URL(value, relativeBase) : new URL(value)).protocol;
        return protocol !== "https:" && protocol !== "javascript:";
      } catch {
        return true;
      }
    };
    if (resolved && check(resolved)) return true;
    if (raw && raw.trim() !== "" && check(raw, base)) return true;
    return false;
  };
  const base: string = baseUriGetter?.call(document) || location.href;
  // Every address the field's form can send to: its own action, and what any submit button puts in its place.
  const destinations = (element: HTMLInputElement): { resolved: string | undefined; raw: string | null }[] => {
    const form = formGetter?.call(element) ?? null;
    if (!form) return [];
    const found: { resolved: string | undefined; raw: string | null }[] = [{ resolved: formActionGetter?.call(form), raw: getAttr.call(form, "action") }];
    const root = element.getRootNode();
    const nodes =
      root instanceof Document
        ? Array.from(Document.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
        : root instanceof ShadowRoot
          ? Array.from(ShadowRoot.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
          : queryAll<Element>("button, input");
    for (const node of nodes) {
      if (node instanceof HTMLButtonElement) {
        if (buttonFormGetter?.call(node) !== form || buttonTypeGetter?.call(node) !== "submit" || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: buttonFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      } else if (node instanceof HTMLInputElement) {
        const type = inputTypeGetter?.call(node);
        if (formGetter?.call(node) !== form || (type !== "submit" && type !== "image") || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: inputFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      }
    }
    return found;
  };
  const insecureFormAction = (element: HTMLInputElement): boolean =>
    location.protocol === "https:" && destinations(element).some(({ resolved, raw }) => isInsecureDestination(resolved, raw, base));
  // The websites, other than this one and the ones allowed, that these fields' forms can send to.
  const otherSites = (elements: HTMLInputElement[]): string[] => {
    const hosts = new Set<string>();
    for (const address of elements.flatMap(destinations).flatMap(({ resolved, raw }) => [resolved, raw])) {
      if (!address || !address.trim()) continue;
      let url: URL;
      try {
        url = new URL(address, base);
      } catch {
        continue;
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") continue;
      const own = url.hostname === location.hostname || allowed.some((host) => (host.startsWith(".") ? url.hostname.endsWith(host) : url.hostname === host));
      if (!own) hosts.add(url.hostname);
    }
    return [...hosts];
  };
  const inputs = queryAll<HTMLInputElement>("input").filter((input) => usable(input) && !insecureFormAction(input));
  const passwordField = inputs.find((input) => input.type === "password") ?? null;
  const textTypes = new Set(["text", "email", "tel", ""]);
  const candidates = inputs.filter((input) => textTypes.has(input.type));
  // The username goes in the password field's own form (or, for fields outside any form, outside
  // one too): never a search box or a newsletter field elsewhere on the page.
  const sameForm = passwordField ? candidates.filter((input) => input.form === passwordField.form) : candidates;
  const looksLikeUsername = (input: HTMLInputElement) =>
    /user|email|login|account|identifier/iu.test(`${input.name} ${input.id} ${input.autocomplete}`);
  let usernameField =
    sameForm.find((input) => input.autocomplete === "username" || input.autocomplete === "email") ?? null;
  if (!usernameField && passwordField) {
    // The last text field before the password field, as forms are laid out.
    const before = sameForm.filter(
      (input) => input.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING
    );
    usernameField = before[before.length - 1] ?? null;
  }
  if (!usernameField && !passwordField) {
    usernameField = candidates.find(looksLikeUsername) ?? null;
  }
  const elsewhere = otherSites([usernameField, passwordField].filter((field) => field !== null));
  if (elsewhere.length > 0) {
    return { ok: false, usernameFilled: false, passwordFilled: false, reason: "other_site", destinations: elsewhere };
  }
  const setValue = (element: HTMLInputElement, value: string) => {
    element.focus();
    // The prototype's setter, so frameworks that track the value notice the change.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(element, value);
    element.dispatchEvent(new Event("input", { bubbles: true }));
    element.dispatchEvent(new Event("change", { bubbles: true }));
  };
  if (usernameField && username) setValue(usernameField, username);
  if (passwordField) setValue(passwordField, password);
  const usernameFilled = Boolean(usernameField && username);
  const passwordFilled = Boolean(passwordField);
  return usernameFilled || passwordFilled
    ? { ok: true, usernameFilled, passwordFilled }
    : { ok: false, usernameFilled, passwordFilled, reason: "no_fields" };
}

/**
 * Fills a generated password into a sign-up form: every visible, empty
 * password field (the new password and its confirmation), or the focused
 * password field. Self-contained, like fillLogin.
 */
export function fillNewPassword(expectedOrigin: string, token: string, password: string, allowed: string[]): TextFillResult {
  if ((globalThis as unknown as Record<symbol, unknown>)[Symbol.for("relocker.document")] !== token || self.origin !== expectedOrigin || location.origin !== expectedOrigin) {
    return { ok: false, filled: 0, reason: "page_changed" };
  }
  const queryAll = <T extends Element>(selector: string): T[] =>
    Array.from(Document.prototype.querySelectorAll.call(document, selector) as NodeListOf<T>);
  const topElement = (x: number, y: number): Element | null => Document.prototype.elementFromPoint.call(document, x, y);
  const usable = (element: HTMLInputElement): boolean => {
    if (element.disabled || element.readOnly) return false;
    if (!element.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let combinedOpacity = 1;
    for (let node: Element | null = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      const opacity = Number.parseFloat(style.opacity);
      if (!Number.isFinite(opacity) || opacity < 0.1) return false;
      combinedOpacity *= opacity;
      if (style.filter && style.filter !== "none") {
        const filter = style.filter;
        const opener = /opacity\s*\(/giu;
        let match: RegExpExecArray | null;
        while ((match = opener.exec(filter)) !== null) {
          const start = match.index + match[0].length;
          const end = filter.indexOf(")", start);
          if (end === -1) return false;
          const raw = filter.slice(start, end).trim();
          const parsed = /^(?:\d+(?:\.\d+)?|\.\d+)(%?)$/u.exec(raw);
          if (!parsed) return false;
          const num = Number.parseFloat(raw);
          const factor = parsed[1] === "%" ? num / 100 : num;
          if (!Number.isFinite(factor) || factor < 0.1) return false;
          combinedOpacity *= Math.min(1, factor);
        }
      }
      if (combinedOpacity < 0.1) return false;
    }
    const box = element.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    // On the screen and not covered: at one of a few points across it, what's on top is the
    // field or its own label (elementFromPoint finds nothing off the screen).
    const y = box.top + box.height / 2;
    return [0.25, 0.5, 0.75].some((share) => {
      const top = topElement(box.left + box.width * share, y);
      return top === element || Array.from(element.labels ?? []).some((label) => label.contains(top));
    });
  };
  const formGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;
  const buttonFormGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "form")?.get;
  const buttonTypeGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "type")?.get;
  const inputTypeGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type")?.get;
  const formActionGetter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")?.get;
  const buttonFormActionGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "formAction")?.get;
  const inputFormActionGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "formAction")?.get;
  const baseUriGetter = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
  const getAttr = Element.prototype.getAttribute;
  const hasAttr = Element.prototype.hasAttribute;
  const isInsecureDestination = (resolved: string | undefined, raw: string | null, base: string): boolean => {
    const check = (value: string, relativeBase?: string): boolean => {
      try {
        const protocol = (relativeBase ? new URL(value, relativeBase) : new URL(value)).protocol;
        return protocol !== "https:" && protocol !== "javascript:";
      } catch {
        return true;
      }
    };
    if (resolved && check(resolved)) return true;
    if (raw && raw.trim() !== "" && check(raw, base)) return true;
    return false;
  };
  const base: string = baseUriGetter?.call(document) || location.href;
  // Every address the field's form can send to: its own action, and what any submit button puts in its place.
  const destinations = (element: HTMLInputElement): { resolved: string | undefined; raw: string | null }[] => {
    const form = formGetter?.call(element) ?? null;
    if (!form) return [];
    const found: { resolved: string | undefined; raw: string | null }[] = [{ resolved: formActionGetter?.call(form), raw: getAttr.call(form, "action") }];
    const root = element.getRootNode();
    const nodes =
      root instanceof Document
        ? Array.from(Document.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
        : root instanceof ShadowRoot
          ? Array.from(ShadowRoot.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
          : queryAll<Element>("button, input");
    for (const node of nodes) {
      if (node instanceof HTMLButtonElement) {
        if (buttonFormGetter?.call(node) !== form || buttonTypeGetter?.call(node) !== "submit" || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: buttonFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      } else if (node instanceof HTMLInputElement) {
        const type = inputTypeGetter?.call(node);
        if (formGetter?.call(node) !== form || (type !== "submit" && type !== "image") || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: inputFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      }
    }
    return found;
  };
  const insecureFormAction = (element: HTMLInputElement): boolean =>
    location.protocol === "https:" && destinations(element).some(({ resolved, raw }) => isInsecureDestination(resolved, raw, base));
  // The websites, other than this one and the ones allowed, that these fields' forms can send to.
  const otherSites = (elements: HTMLInputElement[]): string[] => {
    const hosts = new Set<string>();
    for (const address of elements.flatMap(destinations).flatMap(({ resolved, raw }) => [resolved, raw])) {
      if (!address || !address.trim()) continue;
      let url: URL;
      try {
        url = new URL(address, base);
      } catch {
        continue;
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") continue;
      const own = url.hostname === location.hostname || allowed.some((host) => (host.startsWith(".") ? url.hostname.endsWith(host) : url.hostname === host));
      if (!own) hosts.add(url.hostname);
    }
    return [...hosts];
  };
  const fields = queryAll<HTMLInputElement>('input[type="password"]').filter((input) => usable(input) && !insecureFormAction(input));
  const active = Object.getOwnPropertyDescriptor(Document.prototype, "activeElement")?.get?.call(document) ?? null;
  let targets = fields.filter((field) => field.autocomplete === "new-password");
  if (targets.length === 0) targets = fields.filter((field) => field.value === "");
  if (targets.length === 0 && active instanceof HTMLInputElement && fields.includes(active)) targets = [active];
  const elsewhere = otherSites(targets);
  if (elsewhere.length > 0) return { ok: false, filled: 0, reason: "other_site", destinations: elsewhere };
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  for (const field of targets) {
    field.focus();
    setter?.call(field, password);
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.dispatchEvent(new Event("change", { bubbles: true }));
  }
  return targets.length > 0 ? { ok: true, filled: targets.length } : { ok: false, filled: 0, reason: "no_fields" };
}

/**
 * Fills an authenticator code: a field marked as a one-time code, else one
 * named like one, else the focused text field. Split one-digit-per-box
 * fields get a digit each.
 */
export function fillOneTimeCode(expectedOrigin: string, token: string, code: string, allowed: string[]): TextFillResult {
  if ((globalThis as unknown as Record<symbol, unknown>)[Symbol.for("relocker.document")] !== token || self.origin !== expectedOrigin || location.origin !== expectedOrigin) {
    return { ok: false, filled: 0, reason: "page_changed" };
  }
  const queryAll = <T extends Element>(selector: string): T[] =>
    Array.from(Document.prototype.querySelectorAll.call(document, selector) as NodeListOf<T>);
  const topElement = (x: number, y: number): Element | null => Document.prototype.elementFromPoint.call(document, x, y);
  const usable = (element: HTMLInputElement): boolean => {
    if (element.disabled || element.readOnly) return false;
    if (!element.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let combinedOpacity = 1;
    for (let node: Element | null = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      const opacity = Number.parseFloat(style.opacity);
      if (!Number.isFinite(opacity) || opacity < 0.1) return false;
      combinedOpacity *= opacity;
      if (style.filter && style.filter !== "none") {
        const filter = style.filter;
        const opener = /opacity\s*\(/giu;
        let match: RegExpExecArray | null;
        while ((match = opener.exec(filter)) !== null) {
          const start = match.index + match[0].length;
          const end = filter.indexOf(")", start);
          if (end === -1) return false;
          const raw = filter.slice(start, end).trim();
          const parsed = /^(?:\d+(?:\.\d+)?|\.\d+)(%?)$/u.exec(raw);
          if (!parsed) return false;
          const num = Number.parseFloat(raw);
          const factor = parsed[1] === "%" ? num / 100 : num;
          if (!Number.isFinite(factor) || factor < 0.1) return false;
          combinedOpacity *= Math.min(1, factor);
        }
      }
      if (combinedOpacity < 0.1) return false;
    }
    const box = element.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    // On the screen and not covered: at one of a few points across it, what's on top is the
    // field or its own label (elementFromPoint finds nothing off the screen).
    const y = box.top + box.height / 2;
    return [0.25, 0.5, 0.75].some((share) => {
      const top = topElement(box.left + box.width * share, y);
      return top === element || Array.from(element.labels ?? []).some((label) => label.contains(top));
    });
  };
  const formGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "form")?.get;
  const buttonFormGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "form")?.get;
  const buttonTypeGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "type")?.get;
  const inputTypeGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "type")?.get;
  const formActionGetter = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action")?.get;
  const buttonFormActionGetter = Object.getOwnPropertyDescriptor(HTMLButtonElement.prototype, "formAction")?.get;
  const inputFormActionGetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "formAction")?.get;
  const baseUriGetter = Object.getOwnPropertyDescriptor(Node.prototype, "baseURI")?.get;
  const getAttr = Element.prototype.getAttribute;
  const hasAttr = Element.prototype.hasAttribute;
  const isInsecureDestination = (resolved: string | undefined, raw: string | null, base: string): boolean => {
    const check = (value: string, relativeBase?: string): boolean => {
      try {
        const protocol = (relativeBase ? new URL(value, relativeBase) : new URL(value)).protocol;
        return protocol !== "https:" && protocol !== "javascript:";
      } catch {
        return true;
      }
    };
    if (resolved && check(resolved)) return true;
    if (raw && raw.trim() !== "" && check(raw, base)) return true;
    return false;
  };
  const base: string = baseUriGetter?.call(document) || location.href;
  // Every address the field's form can send to: its own action, and what any submit button puts in its place.
  const destinations = (element: HTMLInputElement): { resolved: string | undefined; raw: string | null }[] => {
    const form = formGetter?.call(element) ?? null;
    if (!form) return [];
    const found: { resolved: string | undefined; raw: string | null }[] = [{ resolved: formActionGetter?.call(form), raw: getAttr.call(form, "action") }];
    const root = element.getRootNode();
    const nodes =
      root instanceof Document
        ? Array.from(Document.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
        : root instanceof ShadowRoot
          ? Array.from(ShadowRoot.prototype.querySelectorAll.call(root, "button, input") as NodeListOf<Element>)
          : queryAll<Element>("button, input");
    for (const node of nodes) {
      if (node instanceof HTMLButtonElement) {
        if (buttonFormGetter?.call(node) !== form || buttonTypeGetter?.call(node) !== "submit" || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: buttonFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      } else if (node instanceof HTMLInputElement) {
        const type = inputTypeGetter?.call(node);
        if (formGetter?.call(node) !== form || (type !== "submit" && type !== "image") || !hasAttr.call(node, "formaction")) continue;
        found.push({ resolved: inputFormActionGetter?.call(node), raw: getAttr.call(node, "formaction") });
      }
    }
    return found;
  };
  const insecureFormAction = (element: HTMLInputElement): boolean =>
    location.protocol === "https:" && destinations(element).some(({ resolved, raw }) => isInsecureDestination(resolved, raw, base));
  // The websites, other than this one and the ones allowed, that these fields' forms can send to.
  const otherSites = (elements: HTMLInputElement[]): string[] => {
    const hosts = new Set<string>();
    for (const address of elements.flatMap(destinations).flatMap(({ resolved, raw }) => [resolved, raw])) {
      if (!address || !address.trim()) continue;
      let url: URL;
      try {
        url = new URL(address, base);
      } catch {
        continue;
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") continue;
      const own = url.hostname === location.hostname || allowed.some((host) => (host.startsWith(".") ? url.hostname.endsWith(host) : url.hostname === host));
      if (!own) hosts.add(url.hostname);
    }
    return [...hosts];
  };
  const textual = new Set(["text", "tel", "number", ""]);
  const inputs = queryAll<HTMLInputElement>("input").filter((input) => usable(input) && textual.has(input.type) && !insecureFormAction(input));
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  const set = (field: HTMLInputElement, value: string) => {
    field.focus();
    setter?.call(field, value);
    field.dispatchEvent(new Event("input", { bubbles: true }));
    field.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const boxes = inputs.filter((input) => input.maxLength === 1);
  if (boxes.length === code.length) {
    const elsewhere = otherSites(boxes);
    if (elsewhere.length > 0) return { ok: false, filled: 0, reason: "other_site", destinations: elsewhere };
    boxes.forEach((box, index) => set(box, code[index]!));
    return { ok: true, filled: boxes.length };
  }
  const active = Object.getOwnPropertyDescriptor(Document.prototype, "activeElement")?.get?.call(document) ?? null;
  const target =
    inputs.find((input) => input.autocomplete === "one-time-code") ??
    inputs.find((input) => /otp|totp|2fa|mfa|one.?time|verification|auth.?code|code/iu.test(`${input.name} ${input.id} ${input.placeholder}`)) ??
    (active instanceof HTMLInputElement && inputs.includes(active) ? active : null);
  if (!target) {
    return { ok: false, filled: 0, reason: "no_fields" };
  }
  const elsewhere = otherSites([target]);
  if (elsewhere.length > 0) return { ok: false, filled: 0, reason: "other_site", destinations: elsewhere };
  set(target, code);
  return { ok: true, filled: 1 };
}
