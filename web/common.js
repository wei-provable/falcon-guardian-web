// Helpers shared by the key page and the form page.

export const STORAGE_KEY = "falcon-guardian-key-v1";

// falcon512.verify operand sizes (synthesizer/program/src/logic/instruction/operation/falcon_verify.rs).
export const SIGNATURE_SIZE = 666;
export const PUBLIC_KEY_SIZE = 897;
export const MESSAGE_SIZE = 32;
export const CONTEXT_SIZE = 16;


export const $ = (id) => document.getElementById(id);

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export function fromHex(hex) {
  const clean = String(hex).trim().replace(/^0x/, "").replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error("Not a valid hex string.");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export const fingerprint = (bytes) => `${toHex(bytes.slice(0, 6))}…${toHex(bytes.slice(-6))}`;

export function bytesEqual(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/** The signing key saved by the key page, or null. */
export function loadStoredKey() {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (!saved) return null;
  try {
    const { signingKey, createdAt } = JSON.parse(saved);
    return { signingKey: fromHex(signingKey), createdAt };
  } catch {
    return null;
  }
}

export function setBadge(el, text, kind) {
  el.textContent = text;
  el.className = "badge" + (kind ? " " + kind : "");
}

export function showError(err) {
  const el = $("error");
  if (!err) { el.hidden = true; return; }
  el.textContent = err instanceof Error ? err.message : String(err);
  el.hidden = false;
}

export function download(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2) + "\n"], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
