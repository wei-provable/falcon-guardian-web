import init, {
  generate_keypair,
  public_key_from_signing_key,
  sign,
  verify,
  public_key_size,
  signature_size_bytes,
} from "./pkg/falcon_wasm.js";
import { STORAGE_KEY, $, toHex, fromHex, fingerprint, loadStoredKey, setBadge, showError, download, MESSAGE_SIZE, CONTEXT_SIZE } from "./common.js";
import { initRegistry, keyChanged } from "./registry.js";

// The test vector signs a random message under an all-zero 16-byte context.
const ZERO_CONTEXT = new Uint8Array(CONTEXT_SIZE);
const LIBRARY = "Poseidon-hashed FN-DSA (snarkVM-wasbad 6add43e8f)";

const state = { signingKey: null, publicKey: null, createdAt: null };

// ---------- key state ----------
function setKey(signingKey, createdAt, note) {
  // Decode first, so a key the module rejects never becomes the page's key.
  const publicKey = public_key_from_signing_key(signingKey);
  state.signingKey = signingKey;
  state.publicKey = publicKey;
  state.createdAt = createdAt;
  localStorage.setItem(STORAGE_KEY, JSON.stringify({ signingKey: toHex(signingKey), createdAt }));
  render(note);
  keyChanged();
}

function forgetKey() {
  state.signingKey = state.publicKey = state.createdAt = null;
  localStorage.removeItem(STORAGE_KEY);
  render();
  keyChanged();
}

function render(note) {
  const has = !!state.signingKey;
  $("no-key").hidden = has;
  $("has-key").hidden = !has;
  $("vector-card").hidden = !has;
  setBadge($("key-status"), has ? "Key ready" : "No key", has ? "ok" : "");
  if (has) {
    $("pk-fingerprint").textContent = fingerprint(state.publicKey);
    $("pk-size").textContent = `· ${state.publicKey.length} bytes`;
    $("pk-hex").value = toHex(state.publicKey);
    $("sk-hex").value = toHex(state.signingKey);
    $("key-meta").textContent = new Date(state.createdAt).toLocaleString() + (note ? ` · ${note}` : "");
  }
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

function onExportVector() {
  showError();
  try {
    const message = crypto.getRandomValues(new Uint8Array(MESSAGE_SIZE));
    const signature = sign(state.signingKey, message, ZERO_CONTEXT);
    const tampered = new Uint8Array(signature);
    tampered[100] ^= 0x01;
    download("falcon-test-vector.json", {
      description: "Falcon-512 test vector for falcon512.verify. TEST USE ONLY: contains a private key.",
      library: LIBRARY,
      logn: 9,
      hashId: "raw (0x00)",
      signingKey: toHex(state.signingKey),
      operands: {
        signature: toHex(signature),
        publicKey: toHex(state.publicKey),
        message: toHex(message),
        context: toHex(ZERO_CONTEXT),
      },
      valid: verify(signature, state.publicKey, message, ZERO_CONTEXT),
      tamperedSignature: toHex(tampered),
      tamperedValid: verify(tampered, state.publicKey, message, ZERO_CONTEXT),
    });
  } catch (err) {
    showError(err);
  }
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
  $("export-vector").addEventListener("click", onExportVector);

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
