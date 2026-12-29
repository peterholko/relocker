import {
  DEFAULT_PASSWORD_OPTIONS,
  generatePassphrase,
  generatePassword,
  passphraseEntropyBits,
  passwordEntropyBits,
  type PasswordOptions
} from "@relocker/crypto";
import { useState } from "react";

import { CopyButton } from "../components/common.js";

export function GeneratorPage() {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [options, setOptions] = useState<PasswordOptions>(DEFAULT_PASSWORD_OPTIONS);
  const [words, setWords] = useState(6);
  const make = (next: PasswordOptions, count: number, which: typeof mode) => {
    try {
      return which === "password" ? generatePassword(next) : generatePassphrase(count);
    } catch {
      return "";
    }
  };
  const [value, setValue] = useState(() => make(DEFAULT_PASSWORD_OPTIONS, 6, "password"));
  const update = (next: PasswordOptions, count = words, which = mode) => {
    setOptions(next);
    setWords(count);
    setMode(which);
    setValue(make(next, count, which));
  };
  const bits = mode === "password" ? passwordEntropyBits(options) : passphraseEntropyBits(words);
  const toggles: { key: keyof PasswordOptions; label: string }[] = [
    { key: "lowercase", label: "a–z" },
    { key: "uppercase", label: "A–Z" },
    { key: "digits", label: "0–9" },
    { key: "symbols", label: "Symbols" },
    { key: "avoidAmbiguous", label: "Avoid look-alikes (Il1O0)" }
  ];

  return (
    <main className="narrow">
      <section className="card stack">
        <h1>Generator</h1>
        <div className="segmented" role="tablist">
          <button type="button" role="tab" aria-selected={mode === "password"} onClick={() => update(options, words, "password")}>
            Password
          </button>
          <button type="button" role="tab" aria-selected={mode === "passphrase"} onClick={() => update(options, words, "passphrase")}>
            Passphrase
          </button>
        </div>
        <p className="generated mono" aria-live="polite">
          {value || "Choose at least one kind of character."}
        </p>
        <div className="row between">
          <span className="hint">About {Math.round(bits)} bits of entropy</span>
          <div className="row">
            <button type="button" className="ghost" onClick={() => setValue(make(options, words, mode))}>
              Regenerate
            </button>
            {value ? <CopyButton value={value} /> : null}
          </div>
        </div>
        {mode === "password" ? (
          <>
            <label className="field">
              <span>Length: {options.length}</span>
              <input
                type="range"
                min={8}
                max={64}
                value={options.length}
                onChange={(event) => update({ ...options, length: Number(event.target.value) })}
              />
            </label>
            <div className="toggles">
              {toggles.map((toggle) => (
                <label className="check" key={toggle.key}>
                  <input
                    type="checkbox"
                    checked={Boolean(options[toggle.key])}
                    onChange={(event) => update({ ...options, [toggle.key]: event.target.checked })}
                  />
                  <span>{toggle.label}</span>
                </label>
              ))}
            </div>
          </>
        ) : (
          <label className="field">
            <span>Words: {words}</span>
            <input type="range" min={4} max={12} value={words} onChange={(event) => update(options, Number(event.target.value))} />
            <small className="hint">From the EFF large wordlist (CC BY 3.0), about 12.9 bits per word.</small>
          </label>
        )}
      </section>
    </main>
  );
}
