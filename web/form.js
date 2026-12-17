import init, { public_key_from_signing_key, sign } from "./pkg/falcon_wasm.js";
import { $, toHex, fingerprint, loadStoredKey, setBadge, showError, download, CONTEXT_SIZE } from "./common.js";
import {
  FORMAT, ALGORITHM, CONTEXT, CONTEXT_TEXT, HANDOFF_KEY,
  canonicalName, encodeMessage, describeMessage, NAME_MAX,
} from "./message.js";

// A signed form carries the four falcon512.verify operands at their exact sizes, as hex:
//   { format, algorithm, fields: { name, date },
//     operands: { signature: 666 B, publicKey: 897 B, message: 32 B, context: 16 B } }
// The message encoding is in message.js; verifying is on the Verify page (verify.js).
console.assert(CONTEXT.length === CONTEXT_SIZE, "the form context must be 16 bytes");

const key = { signingKey: null, publicKey: null };
let lastSigned = null;

// ---------- the form ----------
function readFields() {
  let name;
  try { name = canonicalName($("name").value); } catch (err) { $("name").focus(); throw err; }
  const date = $("date").value;
  if (!date) { $("date").focus(); throw new Error('Fill in "Requested wellness day".'); }
  return { name, date };
}

function updateNameCounter() {
  const n = new TextEncoder().encode($("name").value.normalize("NFC").trim()).length;
  const el = $("name-count");
  el.textContent = `${n} / ${NAME_MAX} bytes`;
  el.classList.toggle("bad-text", n > NAME_MAX);
}

function todayLocal() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function onSign(e) {
  e.preventDefault();
  showError();
  try {
    if (!key.signingKey) throw new Error("There is no Falcon key in this browser. Generate one on the Key page first.");
    const fields = readFields();
    const message = encodeMessage(fields);
    const signature = sign(key.signingKey, message, CONTEXT);
    lastSigned = {
      format: FORMAT,
      algorithm: ALGORITHM,
      fields,
      operands: {
        signature: toHex(signature),
        publicKey: toHex(key.publicKey),
        message: toHex(message),
        context: toHex(CONTEXT),
      },
    };
    $("signed-by").textContent = fingerprint(key.publicKey);
    $("signed-message").textContent = describeMessage(message);
    $("signed-context").textContent = `${toHex(CONTEXT)} ("${CONTEXT_TEXT}")`;
    $("signed-card").hidden = false;
    $("signed-card").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    showError(err);
  }
}

// ---------- wiring ----------
async function main() {
  await init();
  const saved = loadStoredKey();
  if (saved) {
    try {
      key.signingKey = saved.signingKey;
      key.publicKey = public_key_from_signing_key(saved.signingKey);
    } catch {
      key.signingKey = null;
      $("no-key-note").textContent = "The key saved in this browser was made by an earlier version of this page and can't sign for falcon512.verify. ";
      const a = document.createElement("a");
      a.href = "index.html";
      a.textContent = "Generate a new key";
      $("no-key-note").append(a, ".");
    }
  }
  if (key.signingKey) {
    setBadge($("signer-status"), `Key ${fingerprint(key.publicKey)}`, "ok");
  } else {
    $("no-key-note").hidden = false;
    $("sign").disabled = true;
  }

  $("form").addEventListener("submit", onSign);
  $("date").value = todayLocal();
  $("name").addEventListener("input", updateNameCounter);
  updateNameCounter();
  $("download-signed").addEventListener("click", () => {
    if (lastSigned) download(`signed-form-${lastSigned.operands.signature.slice(2, 10)}.json`, lastSigned);
  });
  $("copy-signed").addEventListener("click", () => {
    if (lastSigned) navigator.clipboard.writeText(JSON.stringify(lastSigned, null, 2));
  });
  $("open-verify").addEventListener("click", () => {
    if (lastSigned) sessionStorage.setItem(HANDOFF_KEY, JSON.stringify(lastSigned, null, 2));
  });
}

main().catch(showError);
