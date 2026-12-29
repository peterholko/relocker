import {
  MIN_MASTER_PASSWORD_LENGTH,
  checkNewMasterPassword,
  formatSecretKey,
  generatePassphrase,
  parseSecretKey,
  passphraseEntropyBits,
  type MasterPasswordProblem
} from "@relocker/crypto";
import { base32Encode, timingSafeEqual } from "@relocker/crypto/encoding";
import { totpCode, totpSecondsRemaining, totpStep, totpUri } from "@relocker/crypto/totp";
import QRCode from "qrcode";
import { useEffect, useId, useMemo, useState, type ReactNode } from "react";

import { copySecret } from "../lib/browser.js";
import { PRINTED_KEY_HINT, describeError } from "../lib/errors.js";

export { describeError };

/**
 * A field for the master password. It is marked autocomplete="off", the one standard way to ask a
 * browser not to remember or fill a field, rather than "current-password" or "new-password",
 * which invite the browser's password manager to save the master password into the browser
 * profile, beside the remembered Secret Key. Browsers may still offer to save any password field,
 * so the README asks the owner to decline. It stays type="password": that masks it, and keeps
 * the protections browsers and operating systems give password fields (secure keyboard input).
 */
export function MasterPasswordInput({
  value,
  onChange,
  autoFocus = false
}: {
  value: string;
  onChange: (value: string) => void;
  autoFocus?: boolean;
}) {
  return <input type="password" autoComplete="off" autoFocus={autoFocus} value={value} onChange={(event) => onChange(event.target.value)} />;
}

/**
 * A heading or line with a "?" button beside it. The page says what to do; why, and how it works,
 * waits behind the button. It opens in place rather than on hover, so it works by touch and keyboard.
 */
export function WithHelp({ children, help }: { children: ReactNode; help: ReactNode }) {
  const [open, setOpen] = useState(false);
  const about = useId();
  return (
    <>
      <div className="with-help no-print">
        <div id={about}>{children}</div>
        <button type="button" className="help-button" title="Help" aria-label="Help" aria-describedby={about} aria-expanded={open} onClick={() => setOpen(!open)}>
          ?
        </button>
      </div>
      {open ? <div className="help-text no-print">{help}</div> : null}
    </>
  );
}

export function ErrorText({ error }: { error: unknown }) {
  if (!error) {
    return null;
  }
  return (
    <p className="error" role="alert">
      {describeError(error)}
    </p>
  );
}

/** A QR code drawn as SVG paths: no canvas, no innerHTML, nothing the CSP has to allow. */
export function QrCode({ value, label }: { value: string; label: string }) {
  const path = useMemo(() => {
    const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
    const size = qr.modules.size;
    let d = "";
    for (let y = 0; y < size; y += 1) {
      for (let x = 0; x < size; x += 1) {
        if (qr.modules.get(x, y)) {
          d += `M${x + 4} ${y + 4}h1v1h-1z`;
        }
      }
    }
    return { d, size: size + 8 };
  }, [value]);
  return (
    <svg className="qr" viewBox={`0 0 ${path.size} ${path.size}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={path.size} height={path.size} fill="#fff" />
      <path d={path.d} fill="#000" />
    </svg>
  );
}

export function CopyButton({
  value,
  label = "Copy",
  onCopied
}: {
  value: string;
  label?: string;
  onCopied?: () => void;
}) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) {
      return;
    }
    const timer = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <button
      type="button"
      className="ghost small"
      onClick={() => {
        copySecret(value)
          .then(() => {
            setCopied(true);
            onCopied?.();
          })
          .catch(() => undefined);
      }}
    >
      {copied ? "Copied" : label}
    </button>
  );
}

/** A labelled value, masked until revealed when it's secret. */
export function ValueRow({
  label,
  value,
  secret = false,
  multiline = false,
  onCopied,
  onRevealed
}: {
  label: string;
  value: string | undefined;
  secret?: boolean;
  multiline?: boolean;
  onCopied?: () => void;
  onRevealed?: () => void;
}) {
  const [revealed, setRevealed] = useState(false);
  useEffect(() => {
    const hide = () => setRevealed(false);
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, []);
  if (!value) {
    return null;
  }
  const shown = !secret || revealed ? value : "•".repeat(Math.min(value.length, 16));
  return (
    <div className="value-row">
      <span className="value-label">{label}</span>
      {multiline ? <pre className="value mono">{shown}</pre> : <span className={secret ? "value mono" : "value"}>{shown}</span>}
      <span className="value-actions">
        {secret ? (
          <button
            type="button"
            className="ghost small"
            onClick={() => {
              setRevealed(!revealed);
              if (!revealed) {
                onRevealed?.();
              }
            }}
          >
            {revealed ? "Hide" : "Show"}
          </button>
        ) : null}
        <CopyButton value={value} {...(onCopied ? { onCopied } : {})} />
      </span>
    </div>
  );
}

/** The current code for a login's TOTP seed, with a countdown. */
export function TotpCode({ seed, onCopied }: { seed: Uint8Array; onCopied?: () => void }) {
  const [now, setNow] = useState(Date.now());
  const [code, setCode] = useState<string | null>(null);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);
  const step = totpStep(now);
  useEffect(() => {
    let current = true;
    totpCode(seed, step).then((value) => {
      if (current) {
        setCode(value);
      }
    });
    return () => {
      current = false;
    };
  }, [seed, step]);
  const remaining = totpSecondsRemaining(now);
  return (
    <div className="value-row">
      <span className="value-label">One-time code</span>
      <span className="value mono totp">
        {code ? `${code.slice(0, 3)} ${code.slice(3)}` : "··· ···"}
        <progress max={30} value={remaining} aria-label={`${remaining} seconds left`} />
      </span>
      <span className="value-actions">{code ? <CopyButton value={code} {...(onCopied ? { onCopied } : {})} /> : null}</span>
    </div>
  );
}

const PASSWORD_PROBLEMS: Record<MasterPasswordProblem, string> = {
  empty: "Enter a master password.",
  surrounding_whitespace: "It can't start or end with a space.",
  control_character: "It can't contain line breaks or other control characters.",
  unpaired_surrogate: "It contains a character that can't be encoded.",
  unassigned_character: "It contains a character this browser doesn't know, which could break on other devices.",
  too_new_character:
    "It contains a character too new for some iPhones and Macs, so it might not unlock there. Leave it out.",
  unstable_character:
    "It contains a character that devices encode differently, such as a spacing accent (´ ¨), so it might not unlock everywhere. Use the accented letter itself (é, ü), or leave it out.",
  too_short: `Use at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`
};

/**
 * Picks a new master password: a generated six-word passphrase by default,
 * or a custom one that passes the policy. Either way it must be typed back.
 */
export function PassphraseChooser({ onChange }: { onChange: (password: string | null) => void }) {
  const [mode, setMode] = useState<"generated" | "custom">("generated");
  const [generated, setGenerated] = useState(() => generatePassphrase());
  const [custom, setCustom] = useState("");
  const [confirm, setConfirm] = useState("");
  const chosen = mode === "generated" ? generated : custom;
  const problem = mode === "custom" ? checkNewMasterPassword(custom) : null;
  const matches = confirm === chosen;

  useEffect(() => {
    onChange(!problem && matches && chosen ? chosen : null);
  }, [chosen, problem, matches, onChange]);

  return (
    <div className="stack">
      <div className="segmented" role="tablist">
        <button type="button" role="tab" aria-selected={mode === "generated"} onClick={() => setMode("generated")}>
          Generated passphrase
        </button>
        <button type="button" role="tab" aria-selected={mode === "custom"} onClick={() => setMode("custom")}>
          My own
        </button>
      </div>
      {mode === "generated" ? (
        <div className="stack">
          <p className="passphrase mono">{generated}</p>
          <div className="row">
            <button type="button" className="ghost" onClick={() => setGenerated(generatePassphrase())}>
              Another one
            </button>
            <span className="hint">About {Math.round(passphraseEntropyBits(6))} bits. Write it down somewhere safe.</span>
          </div>
        </div>
      ) : (
        <label className="field">
          <span>Master password</span>
          <MasterPasswordInput value={custom} onChange={setCustom} />
          {custom && problem ? <small className="error">{PASSWORD_PROBLEMS[problem]}</small> : null}
          <small className="hint">
            Several unrelated words are strong and easy to remember.
          </small>
        </label>
      )}
      <label className="field">
        <span>Type it again</span>
        <MasterPasswordInput value={confirm} onChange={setConfirm} />
        {confirm && !matches ? <small className="error">That doesn't match.</small> : null}
      </label>
    </div>
  );
}

export function useSecretKeyText(secretKey: Uint8Array | null): string | null {
  const [text, setText] = useState<string | null>(null);
  useEffect(() => {
    if (!secretKey) {
      setText(null);
      return;
    }
    let current = true;
    formatSecretKey(secretKey).then((formatted) => {
      if (current) {
        setText(formatted);
      }
    });
    return () => {
      current = false;
    };
  }, [secretKey]);
  return text;
}

/** The printable Emergency Kit. It never contains the master password. */
/**
 * Prints the kit beside the button that was pressed, and only that one: two
 * kits on the page (the current one and a replacement) would print on top of
 * each other, and keeping the wrong one locks you out.
 */
export function printKit(from: HTMLElement): void {
  const kit = from.closest(".stack, section, main")?.querySelector<HTMLElement>(".kit");
  if (!kit) {
    window.print();
    return;
  }
  kit.dataset.printing = "true";
  document.body.classList.add("printing-one");
  try {
    window.print();
  } finally {
    delete kit.dataset.printing;
    document.body.classList.remove("printing-one");
  }
}

export function EmergencyKit({ secretKeyText, createdAt }: { secretKeyText: string; createdAt: Date }) {
  return (
    <section className="kit" aria-label="Emergency Kit">
      <header>
        <h2>Relocker Emergency Kit</h2>
        <p>
          Created {createdAt.toLocaleDateString(undefined, { dateStyle: "long" })} for <strong>{window.location.origin}</strong>
        </p>
      </header>
      <div className="kit-body">
        <div className="stack">
          <div>
            <h3>Secret Key</h3>
            <p className="secret-key mono">{secretKeyText}</p>
          </div>
          <div>
            <h3>Master password</h3>
            <div className="write-in" />
            <p className="hint">Write it by hand, or leave this blank.</p>
          </div>
        </div>
        <QrCode value={secretKeyText} label="Secret Key as a QR code" />
      </div>
      <ul className="kit-notes">
        <li>Signing in needs the master password, this Secret Key, and a code from your authenticator app.</li>
        <li>Nobody can reset the master password or the Secret Key. Lose both copies and the vault is gone.</li>
        <li>Lost authenticator: set a RECOVERY_TOKEN Worker secret and use the recovery page (see docs/design.md).</li>
        <li>Keep this sheet somewhere safe and offline, away from your Relocker OTP backup key.</li>
      </ul>
    </section>
  );
}

/** Asks for the Secret Key back, so nobody finishes setup without a copy. */
export function SecretKeyConfirm({ secretKey, onConfirmed }: { secretKey: Uint8Array; onConfirmed: () => void }) {
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const confirm = async () => {
    if (!text.trim()) return;
    try {
      const parsed = await parseSecretKey(text);
      if (!timingSafeEqual(parsed, secretKey)) {
        setProblem("That's a valid Secret Key, but not this one.");
        return;
      }
      onConfirmed();
    } catch {
      setProblem(`That isn't a valid Secret Key. ${PRINTED_KEY_HINT}`);
    }
  };
  // Not a <form>: Settings shows this inside its own form, and a form nested in a form submits
  // natively in Chrome (the page reloads and no handler runs).
  return (
    <div className="stack">
      <label className="field">
        <span>Type the Secret Key from your saved kit</span>
        <input
          className="mono"
          autoComplete="off"
          autoCapitalize="characters"
          spellCheck={false}
          value={text}
          onChange={(event) => {
            setText(event.target.value);
            setProblem(null);
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              // Enter confirms the key; it must not submit a form this sits in.
              event.preventDefault();
              void confirm();
            }
          }}
          placeholder="RLSK-…"
        />
      </label>
      {problem ? <p className="error">{problem}</p> : null}
      <div className="row end">
        <button type="button" className="primary" disabled={!text.trim()} onClick={() => void confirm()}>
          Confirm
        </button>
      </div>
    </div>
  );
}

/** Shows a new TOTP seed to scan and collects a code from it. */
export function TotpEnroll({
  seed,
  code,
  onCode,
  children
}: {
  seed: Uint8Array;
  code: string;
  onCode: (code: string) => void;
  children?: ReactNode;
}) {
  const uri = useMemo(() => totpUri(seed, { issuer: "Relocker", account: window.location.host }), [seed]);
  const text = useMemo(() => base32Encode(seed).match(/.{1,4}/gu)!.join(" "), [seed]);
  return (
    <div className="enroll">
      <QrCode value={uri} label="Authenticator setup QR code" />
      <div className="stack">
        <p>Scan this with your authenticator app, or enter the key by hand:</p>
        <p className="mono small-text">{text}</p>
        <label className="field">
          <span>Code from the app</span>
          <input
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            value={code}
            onChange={(event) => onCode(event.target.value.replace(/\D/gu, ""))}
          />
        </label>
        {children}
      </div>
    </div>
  );
}

export function Spinner({ label }: { label: string }) {
  return (
    <span className="spinner" role="status">
      <span aria-hidden="true" className="spinner-dot" />
      {label}
    </span>
  );
}
