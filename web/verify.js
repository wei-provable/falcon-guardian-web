import init, { public_key_from_signing_key, verify } from "./pkg/falcon_wasm.js";
import {
  $, fromHex, fingerprint, bytesEqual, loadStoredKey, setBadge, showError,
  SIGNATURE_SIZE, PUBLIC_KEY_SIZE, MESSAGE_SIZE, CONTEXT_SIZE,
} from "./common.js";
import { FORMAT, CONTEXT, CONTEXT_TEXT, HANDOFF_KEY, decodeMessage } from "./message.js";

// The public key of the key saved in this browser, if any, to label "your key".
let myPublicKey = null;

function verdict(id, ok, yes, no) {
  const el = $(id);
  el.textContent = ok ? yes : no;
  el.className = ok ? "ok-text" : "bad-text";
}

function operand(doc, name, size) {
  const hex = doc.operands?.[name];
  if (typeof hex !== "string") throw new Error(`The signed form has no ${name} operand.`);
  const bytes = fromHex(hex);
  if (bytes.length !== size) throw new Error(`The ${name} operand must be ${size} bytes; it is ${bytes.length}.`);
  return bytes;
}

function onVerify() {
  showError();
  $("verify-result").hidden = true;
  let doc;
  try {
    doc = JSON.parse($("verify-input").value);
  } catch {
    setBadge($("verify-status"), "Not valid JSON", "bad");
    return;
  }
  try {
    if (doc.format !== FORMAT) throw new Error(`This isn't a signed form in the current format ("${FORMAT}").`);
    const fields = doc.fields ?? {};
    if (typeof fields.name !== "string" || typeof fields.date !== "string") throw new Error("The signed form's fields are malformed.");

    const signature = operand(doc, "signature", SIGNATURE_SIZE);
    const publicKey = operand(doc, "publicKey", PUBLIC_KEY_SIZE);
    const message = operand(doc, "message", MESSAGE_SIZE);
    const context = operand(doc, "context", CONTEXT_SIZE);

    // What falcon512.verify would compute on chain.
    const sigOk = verify(signature, publicKey, message, context);
    // Decode the message strictly, then compare it with the readable fields.
    let decoded = null, decodeError = null;
    try { decoded = decodeMessage(message); } catch (err) { decodeError = err.message; }
    const fieldsMatch = !!decoded && decoded.name === fields.name && decoded.date === fields.date;
    const contextOk = bytesEqual(context, CONTEXT);
    const mine = myPublicKey && bytesEqual(publicKey, myPublicKey);

    verdict("vr-signature", sigOk, "Valid: falcon512.verify returns true", "Invalid: falcon512.verify returns false");
    verdict("vr-fields-match", fieldsMatch, "The name and requested wellness day match the signed message",
      decodeError ? `Not a valid form message: ${decodeError}` : "Changed: the name or requested wellness day differ from the signed message");
    verdict("vr-context", contextOk, CONTEXT_TEXT, "Not this form's context");
    $("vr-signer").innerHTML = "";
    const fp = document.createElement("span");
    fp.className = "mono";
    fp.textContent = fingerprint(publicKey);
    $("vr-signer").append(fp, mine ? " · your key" : " · not the key in this browser");

    const tbody = $("vr-fields");
    tbody.innerHTML = "";
    for (const [label, value] of [["Name", fields.name], ["Requested wellness day", fields.date]]) {
      const tr = document.createElement("tr");
      const th = document.createElement("th");
      const td = document.createElement("td");
      th.textContent = label;
      td.textContent = value;
      tr.append(th, td);
      tbody.append(tr);
    }
    $("verify-result").hidden = false;
    const valid = sigOk && fieldsMatch && contextOk;
    setBadge($("verify-status"), valid ? "Valid" : "Rejected", valid ? "ok" : "bad");
  } catch (err) {
    setBadge($("verify-status"), "Rejected", "bad");
    showError(err);
  }
}

async function onVerifyFile(e) {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  $("verify-input").value = await file.text();
  onVerify();
}

async function main() {
  await init();
  const saved = loadStoredKey();
  if (saved) {
    try { myPublicKey = public_key_from_signing_key(saved.signingKey); } catch { myPublicKey = null; }
  }

  $("verify").addEventListener("click", onVerify);
  $("verify-file").addEventListener("change", onVerifyFile);

  // A form just signed on the Sign page arrives here once, then is cleared.
  const handoff = sessionStorage.getItem(HANDOFF_KEY);
  if (handoff) {
    sessionStorage.removeItem(HANDOFF_KEY);
    $("verify-input").value = handoff;
    onVerify();
  }
}

main().catch(showError);
