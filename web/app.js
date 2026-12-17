import init, {
  generate_keypair,
  public_key_from_signing_key,
  sign,
  verify,
  public_key_size,
  signature_size_bytes,
} from "./pkg/falcon_wasm.js";
import { STORAGE_KEY, $, toHex, fromHex, fingerprint, loadStoredKey, setBadge, showError, download, CONTEXT_SIZE } from "./common.js";
import { initRegistry, keyChanged } from "./registry.js";

// The raw-digest test on this page signs under an all-zero 16-byte context.
const ZERO_CONTEXT = new Uint8Array(CONTEXT_SIZE);
const LIBRARY = "Poseidon-hashed FN-DSA (snarkVM-wasbad 6add43e8f)";

const state = { signingKey: null, publicKey: null, createdAt: null, digest: null, signature: null };

// ---------- key state ----------
function setKey(signingKey, createdAt, note) {
  // Decode first, so a key the module rejects never becomes the page's key.
  const publicKey = public_key_from_signing_key(signingKey);
  state.signingKey = signingKey;
  state.publicKey = publicKey;
  state.createdAt = createdAt;
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ signingKey: toHex(signingKey), createdAt }));
  resetSignature();
  render(note);
  keyChanged();
}

function forgetKey() {
  state.signingKey = state.publicKey = state.createdAt = null;
  localStorage.removeItem(STORAGE_KEY);
  resetSignature();
  render();
  keyChanged();
}

function resetSignature() {
  state.signature = null;
  state.digest = null;
  $("sig-hex").value = "";
  $("sig-field").hidden = true;
  setBadge($("verify-status"), "Not signed");
}

function render(note) {
  const has = !!state.signingKey;
  $("no-key").hidden = has;
  $("has-key").hidden = !has;
  $("sign-card").hidden = !has;
  $("vector-card").hidden = !has;
  setBadge($("key-status"), has ? "Key ready" : "No key", has ? "ok" : "");
  if (has) {
    $("pk-fingerprint").textContent = fingerprint(state.publicKey);
    $("pk-size").textContent = `· ${state.publicKey.length} bytes`;
    $("pk-hex").value = toHex(state.publicKey);
    $("sk-hex").value = toHex(state.signingKey);
    $("key-meta").textContent = new Date(state.createdAt).toLocaleString() + (note ? ` · ${note}` : "");
  }
  const signed = !!state.signature;
  $("verify").disabled = !signed;
  $("tamper").disabled = !signed;
  $("export-vector").disabled = !signed;
}

// ---------- actions ----------
function onGenerate() {
  showError();
  const t0 = performance.now();
  const kp = generate_keypair();
  const ms = Math.round(performance.now() - t0);
  setKey(kp.signingKey, new Date().toISOString(), `generated in ${ms} ms`);
  kp.free();
}

async function onImport(e) {
  showError();
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    if (data.scheme !== "falcon-512" || !data.signingKey) throw new Error("This is not a Falcon guardian key file.");
    setKey(fromHex(data.signingKey), data.createdAt || new Date().toISOString(), "imported");
  } catch (err) {
    showError(err);
  }
}

function onDownload() {
  download(`falcon-key-${toHex(state.publicKey.slice(0, 4))}.json`, {
    scheme: "falcon-512",
    library: LIBRARY,
    createdAt: state.createdAt,
    publicKey: toHex(state.publicKey),
    signingKey: toHex(state.signingKey),
  });
}

function readDigest() {
  const bytes = fromHex($("digest").value);
  if (bytes.length !== 32) throw new Error(`The digest must be 32 bytes (64 hex characters); this one is ${bytes.length} bytes.`);
  return bytes;
}

function onSign() {
  showError();
  try {
    const digest = readDigest();
    const signature = sign(state.signingKey, digest, ZERO_CONTEXT);
    state.digest = digest;
    state.signature = signature;
    $("sig-hex").value = toHex(signature);
    $("sig-size").textContent = `· ${signature.length} bytes`;
    $("sig-field").hidden = false;
    setBadge($("verify-status"), "Signed");
    render();
  } catch (err) {
    showError(err);
  }
}

function onVerify() {
  showError();
  try {
    const digest = readDigest();
    const signature = fromHex($("sig-hex").value);
    const ok = verify(signature, state.publicKey, digest, ZERO_CONTEXT);
    setBadge($("verify-status"), ok ? "Valid signature" : "Rejected", ok ? "ok" : "bad");
  } catch (err) {
    setBadge($("verify-status"), "Rejected", "bad");
    showError(err);
  }
}

function tamper(signature) {
  const out = new Uint8Array(signature);
  out[100] ^= 0x01;
  return out;
}

function onTamper() {
  showError();
  try {
    const sig = fromHex($("sig-hex").value);
    $("sig-hex").value = toHex(tamper(sig));
    onVerify();
  } catch (err) {
    showError(err);
  }
}

function onExportVector() {
  const tampered = tamper(state.signature);
  download("falcon-test-vector.json", {
    description: "Falcon-512 test vector for falcon512.verify. TEST USE ONLY: contains a private key.",
    library: LIBRARY,
    logn: 9,
    hashId: "raw (0x00)",
    signingKey: toHex(state.signingKey),
    operands: {
      signature: toHex(state.signature),
      publicKey: toHex(state.publicKey),
      message: toHex(state.digest),
      context: toHex(ZERO_CONTEXT),
    },
    valid: verify(state.signature, state.publicKey, state.digest, ZERO_CONTEXT),
    tamperedSignature: toHex(tampered),
    tamperedValid: verify(tampered, state.publicKey, state.digest, ZERO_CONTEXT),
  });
}

function randomDigest() {
  $("digest").value = toHex(crypto.getRandomValues(new Uint8Array(32)));
}

// ---------- wiring ----------
async function main() {
  await init();
  console.assert(public_key_size() === 897 && signature_size_bytes() === 666, "unexpected Falcon sizes");

  $("generate").addEventListener("click", onGenerate);
  $("import-file").addEventListener("change", onImport);
  $("download").addEventListener("click", onDownload);
  $("forget").addEventListener("click", () => {
    if (confirm("Forget this key? Download it first if you need it again.")) forgetKey();
  });
  $("reveal-sk").addEventListener("click", (e) => {
    const revealed = $("sk-hex").classList.toggle("revealed");
    e.target.textContent = revealed ? "Hide" : "Show";
  });
  document.querySelectorAll("[data-copy]").forEach((btn) =>
    btn.addEventListener("click", () => navigator.clipboard.writeText($(btn.dataset.copy).value)),
  );
  $("random-digest").addEventListener("click", randomDigest);
  $("sign").addEventListener("click", onSign);
  $("verify").addEventListener("click", onVerify);
  $("tamper").addEventListener("click", onTamper);
  $("export-vector").addEventListener("click", onExportVector);
  $("digest").addEventListener("input", () => { if (state.signature) setBadge($("verify-status"), "Digest changed"); });

  randomDigest();
  initRegistry(() => (state.signingKey ? { signingKey: state.signingKey, publicKey: state.publicKey } : null));

  const saved = loadStoredKey();
  if (saved) {
    try {
      setKey(saved.signingKey, saved.createdAt, "restored from this browser");
      return;
    } catch {
      showError("The key saved in this browser was made by an earlier version of this page and can't sign for falcon512.verify. Generate a new key; it replaces the old one.");
    }
  }
  render();
}

main().catch(showError);
