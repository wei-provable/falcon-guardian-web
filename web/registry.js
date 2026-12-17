// Key registries, signing as a member and identifying the registry, on the Key page.
// Recreates snarkVM-wasbad's test_falcon512_verify_member_of_registries_at_v25 in the browser.
import {
  generate_keypair,
  key_leaf,
  registry_tag,
  registry_root,
  registry_proof,
  root_from_path,
  sign,
  verify,
} from "./pkg/falcon_wasm.js";
import { $, toHex, fromHex, fingerprint, setBadge, showError, download, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, MESSAGE_SIZE, CONTEXT_SIZE } from "./common.js";
import {
  aleoInputs,
  canonicalMessageText,
  canonicalRegistryName,
  CAPACITY,
  CONTEXT,
  CONTEXT_TEXT,
  decodeMemberMessage,
  encodeMemberMessage,
  EXAMPLE_MESSAGE,
  EXAMPLE_REGISTRIES,
  EXAMPLE_SIGNER,
  findRoot,
  FUNCTION_NAME,
  leavesAt,
  NAME_MAX,
  PROGRAM_ID,
  programSource,
  PROOF_FORMAT,
  REGISTRY_STORAGE_KEY,
  TEXT_MAX,
} from "./member.js";

let getKey = () => null; // { signingKey, publicKey } or null
let myLeaf = null; // the leaf of the current key, cached per key
let myLeafFor = null;
let lastProof = null;
const open = new Set(); // names of expanded registries

// ---------- storage ----------
function loadRegistries() {
  try {
    const list = JSON.parse(localStorage.getItem(REGISTRY_STORAGE_KEY) || "[]");
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function saveRegistries(list) {
  localStorage.setItem(REGISTRY_STORAGE_KEY, JSON.stringify(list));
}

// ---------- helpers ----------
const utf8Length = (s) => new TextEncoder().encode(s).length;
const shortField = (f) => (f.length > 26 ? `${f.slice(0, 10)}…${f.slice(-14)}` : f);
const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) node.setAttribute(k, v === true ? "" : v);
  }
  node.append(...children.filter((c) => c != null));
  return node;
}

function currentLeaf() {
  const key = getKey();
  if (!key) return null;
  if (myLeafFor !== key.publicKey) {
    myLeaf = key_leaf(key.publicKey);
    myLeafFor = key.publicKey;
  }
  return myLeaf;
}

/** The index of the current key among a registry's members, or -1. */
const myMemberIndex = (registry) => registry.members.findIndex((m) => m.leaf === currentLeaf());

/** Runs a slow action after the browser has painted a "Working…" badge. */
function busy(badge, action) {
  showError();
  const before = badge.textContent;
  setBadge(badge, "Working…");
  setTimeout(() => {
    try {
      action();
    } catch (err) {
      setBadge(badge, before);
      showError(err);
    }
  }, 20);
}

// ---------- registry actions ----------
function createRegistry(list, rawName) {
  const name = canonicalRegistryName(rawName);
  if (list.some((r) => r.name === name)) throw new Error(`There is already a registry named "${name}".`);
  const tag = registry_tag(name);
  const registry = { name, tag, members: [], roots: [registry_root([tag])], createdAt: new Date().toISOString() };
  list.push(registry);
  return registry;
}

function addKey(registry, publicKey, label) {
  if (registry.members.length >= CAPACITY) throw new Error(`"${registry.name}" is full: it holds ${CAPACITY} keys.`);
  const leaf = key_leaf(publicKey);
  if (registry.members.some((m) => m.leaf === leaf)) throw new Error(`This key is already in "${registry.name}".`);
  registry.members.push({ label, leaf, fingerprint: fingerprint(publicKey), addedAt: new Date().toISOString() });
  registry.roots.push(registry_root(leavesAt(registry, registry.members.length)));
}

function randomPublicKey() {
  const kp = generate_keypair();
  const publicKey = kp.publicKey; // the private key is dropped: these stand in for other people's keys
  kp.free();
  return publicKey;
}

function update(mutate) {
  const list = loadRegistries();
  mutate(list);
  saveRegistries(list);
  render();
}

function onCreate() {
  busy($("registry-status"), () => {
    const name = canonicalRegistryName($("registry-name").value);
    open.add(name); // before update() renders the list
    update((list) => createRegistry(list, name));
    $("registry-name").value = "";
    renderNameCount();
  });
}

function onLoadExample() {
  const key = getKey();
  if (!key) return showError("Generate or import your key first: it becomes the test's signer.");
  const existing = loadRegistries().filter((r) => EXAMPLE_REGISTRIES.includes(r.name)).map((r) => r.name);
  if (existing.length && !confirm(`Replace the registries ${existing.map((n) => `"${n}"`).join(", ")}?`)) return;
  busy($("registry-status"), () => {
    open.clear();
    open.add(EXAMPLE_SIGNER.registry); // before update() renders the list
    update((list) => {
      for (let i = list.length - 1; i >= 0; i--) if (EXAMPLE_REGISTRIES.includes(list[i].name)) list.splice(i, 1);
      for (const name of EXAMPLE_REGISTRIES) {
        const registry = createRegistry(list, name);
        for (let member = 0; member < 3; member++) {
          const mine = name === EXAMPLE_SIGNER.registry && member === EXAMPLE_SIGNER.member;
          addKey(registry, mine ? key.publicKey : randomPublicKey(), mine ? `You (member ${member})` : `Member ${member}`);
        }
      }
    });
    $("member-text").value = EXAMPLE_MESSAGE;
    renderTextCount();
    selectRegistry(EXAMPLE_SIGNER.registry);
  });
}

// ---------- registry list ----------
function renderRegistry(registry, index) {
  const mine = myMemberIndex(registry);
  const n = registry.members.length;
  const act = (fn) => () => busy($("registry-status"), () => update((list) => fn(list[index])));

  const pasteArea = el("textarea", { class: "mono", rows: 3, spellcheck: "false", placeholder: `${PUBLIC_KEY_SIZE * 2} hex characters` });
  const members = el("table", { class: "fields-table members-table" },
    el("tr", {}, el("th", { text: "Leaf" }), el("th", { text: "Key" }), el("th", { text: "Added" })),
    el("tr", {}, el("td", { text: "0" }), el("td", { class: "muted", text: "Tag: hash of the registry's name" }), el("td", { text: "–" })),
    ...registry.members.map((m, i) =>
      el("tr", {}, el("td", { text: String(i + 1) }),
        el("td", {}, `${m.label} · `, el("span", { class: "mono", text: m.fingerprint }), i === mine ? el("span", { class: "badge ok inline", text: "your key" }) : null),
        el("td", { text: `root ${i + 1}` }))),
  );
  const history = el("table", { class: "fields-table" },
    ...registry.roots.map((root, v) =>
      el("tr", {}, el("th", { text: `After ${plural(v, "key")}` }), el("td", { class: "mono", text: root }))),
  );

  const details = el("details", { class: "collapsible", open: open.has(registry.name),
    ontoggle: (e) => (e.target.open ? open.add(registry.name) : open.delete(registry.name)) },
    el("summary", { class: "card-head" },
      el("span", { class: "summary-title" }, el("span", { class: "chevron", "aria-hidden": "true" }), el("h3", { text: registry.name })),
      el("span", { class: "badge" + (mine >= 0 ? " ok" : ""), text: plural(n, "key") + (mine >= 0 ? " · yours" : "") })),
    el("dl", { class: "facts" },
      el("div", {}, el("dt", { text: "Root" }), el("dd", {}, el("span", { class: "mono", text: shortField(registry.roots[n]) }), el("span", { class: "muted", text: ` after ${plural(n, "key")}` }))),
      el("div", {}, el("dt", { text: "Tag" }), el("dd", { class: "mono", text: shortField(registry.tag) }))),
    members,
    el("div", { class: "row" },
      el("button", { class: "primary", disabled: !getKey() || mine >= 0,
        onclick: act((r) => addKey(r, getKey().publicKey, `You (member ${r.members.length})`)) }, mine >= 0 ? "Your key is in" : "Add my key"),
      el("button", { class: "secondary", onclick: act((r) => addKey(r, randomPublicKey(), `Member ${r.members.length}`)) }, "Add a random key"),
      el("button", { class: "danger", onclick: () => {
        if (confirm(`Delete the registry "${registry.name}" from this browser?`)) update((list) => list.splice(index, 1));
      } }, "Delete")),
    el("details", {},
      el("summary", { text: "Add someone's public key" }),
      pasteArea,
      el("div", { class: "row" }, el("button", { class: "secondary", onclick: () => {
        const hex = pasteArea.value;
        busy($("registry-status"), () => update((list) => {
          const publicKey = fromHex(hex);
          if (publicKey.length !== PUBLIC_KEY_SIZE) throw new Error(`A public key is ${PUBLIC_KEY_SIZE} bytes; this one is ${publicKey.length}.`);
          addKey(list[index], publicKey, `Pasted key (member ${list[index].members.length})`);
        }));
      } }, "Add key"))),
    el("details", {}, el("summary", { text: `Root history (${registry.roots.length} roots)` }), history),
  );
  return el("div", { class: "registry" }, details);
}

function render() {
  const list = loadRegistries();
  $("registry-list").replaceChildren(...list.map(renderRegistry));
  setBadge($("registry-status"), list.length ? `${list.length} ${list.length === 1 ? "registry" : "registries"}` : "None", list.length ? "ok" : "");
  renderMemberForm(list);
}

function renderNameCount() {
  const n = utf8Length($("registry-name").value.normalize("NFC").trim());
  $("registry-name-count").textContent = `${n} / ${NAME_MAX} bytes`;
  $("registry-name-count").className = n > NAME_MAX ? "bad-text" : "muted";
}

// ---------- signing as a member ----------
function renderMemberForm(list = loadRegistries()) {
  const key = getKey();
  $("member-card").hidden = !key;
  if (!key) return;
  const mine = list.filter((r) => myMemberIndex(r) >= 0);
  $("member-empty").hidden = mine.length > 0;
  $("member-form").hidden = mine.length === 0;
  const select = $("member-registry");
  const previous = select.value;
  select.replaceChildren(...mine.map((r) => el("option", { value: r.name, text: r.name })));
  if (mine.some((r) => r.name === previous)) select.value = previous;
  renderVersions();
}

function selectRegistry(name) {
  $("member-registry").value = name;
  renderVersions();
}

function selectedRegistry() {
  return loadRegistries().find((r) => r.name === $("member-registry").value) || null;
}

function renderVersions() {
  const registry = selectedRegistry();
  const select = $("member-version");
  if (!registry) { select.replaceChildren(); return; }
  const first = myMemberIndex(registry) + 1; // your key is in every root from this version on
  const latest = registry.members.length;
  const previous = Number(select.value);
  select.replaceChildren(...Array.from({ length: latest - first + 1 }, (_, i) => {
    const v = latest - i;
    return el("option", { value: String(v), text: `After ${plural(v, "key")}${v === latest ? " (latest)" : ""}` });
  }));
  select.value = String(previous >= first && previous <= latest ? previous : latest);
  renderAnonymity();
}

function renderAnonymity() {
  const registry = selectedRegistry();
  const v = Number($("member-version").value);
  if (!registry || !v) { $("member-anonymity").textContent = ""; return; }
  const latest = registry.members.length;
  $("member-anonymity").textContent =
    `Anyone who knows this registry's roots learns the signer is one of its first ${plural(v, "key")}` +
    (v < latest ? `, not one of all ${latest}. The latest root hides you best.` : ".");
}

function renderTextCount() {
  const n = utf8Length($("member-text").value.normalize("NFC").trim());
  $("member-text-count").textContent = `${n} / ${TEXT_MAX} bytes`;
  $("member-text-count").className = n > TEXT_MAX ? "bad-text" : "muted";
}

function onMemberSign() {
  busy($("member-status"), () => {
    const key = getKey();
    const registry = selectedRegistry();
    if (!key || !registry) throw new Error("Choose a registry that holds your key.");
    const version = Number($("member-version").value);
    const index = myMemberIndex(registry) + 1;
    if (index < 1 || index > version) throw new Error("Your key is not in that root.");
    const text = canonicalMessageText($("member-text").value);
    const message = encodeMemberMessage(text);
    const root = registry.roots[version];

    const path = registry_proof(leavesAt(registry, version), index);
    const merkleProof = { siblings: path.siblings, leafIndexBits: Array.from(path.leafIndexBits) };
    path.free();
    const signature = sign(key.signingKey, message, CONTEXT);

    const operands = { signature, publicKey: key.publicKey, message, context: CONTEXT, root, merkleProof };
    const checks = runChecks(operands);
    if (!checks.pathOk || !checks.signatureOk) throw new Error("The membership proof failed its own check. Please report this.");

    lastProof = {
      format: PROOF_FORMAT,
      program: PROGRAM_ID,
      function: FUNCTION_NAME,
      message: text,
      inputs: {
        signature: toHex(signature),
        publicKey: toHex(key.publicKey),
        message: toHex(message),
        context: toHex(CONTEXT),
        root,
        merkleProof,
      },
      visibility: { signature: "private", publicKey: "private", message: "public", context: "public", root: "public", merkleProof: "private" },
      aleoInputs: aleoInputs(operands),
    };

    $("member-root").textContent = shortField(root);
    $("member-pk").textContent = fingerprint(key.publicKey);
    $("member-leaf-index").textContent = `${index} (leaf 0 is the tag)`;
    $("member-checks").textContent = `the path leads to the root, and falcon512.verify returns true (after ${plural(version, "key")} of "${registry.name}")`;
    $("member-inputs").value = lastProof.aleoInputs.join("\n");
    $("member-result").hidden = false;
    setBadge($("member-status"), "Signed", "ok");
  });
}

/** The checks the program makes: the Merkle path assert, then falcon512.verify. */
function runChecks({ signature, publicKey, message, context, root, merkleProof }) {
  const pathRoot = root_from_path(key_leaf(publicKey), merkleProof.siblings, Uint8Array.from(merkleProof.leafIndexBits, (b) => (b ? 1 : 0)));
  return { pathOk: pathRoot === root, signatureOk: verify(signature, publicKey, message, context) };
}

// ---------- identifying the registry ----------
function readProof(json) {
  let doc;
  try { doc = JSON.parse(json); } catch { throw new Error("Not valid JSON."); }
  if (!doc || doc.format !== PROOF_FORMAT) throw new Error(`This isn't a membership proof ("${PROOF_FORMAT}").`);
  const i = doc.inputs || {};
  const bytes = (name, hex, size) => {
    const b = fromHex(hex || "");
    if (b.length !== size) throw new Error(`The ${name} must be ${size} bytes; it is ${b.length}.`);
    return b;
  };
  const mp = i.merkleProof || {};
  if (!Array.isArray(mp.siblings) || !Array.isArray(mp.leafIndexBits)) throw new Error("The Merkle path is missing.");
  if (typeof i.root !== "string") throw new Error("The root is missing.");
  return {
    signature: bytes("signature", i.signature, SIGNATURE_SIZE),
    publicKey: bytes("public key", i.publicKey, PUBLIC_KEY_SIZE),
    message: bytes("message", i.message, MESSAGE_SIZE),
    context: bytes("context", i.context, CONTEXT_SIZE),
    root: i.root,
    merkleProof: { siblings: mp.siblings.map(String), leafIndexBits: mp.leafIndexBits.map(Boolean) },
  };
}

function onIdentify() {
  showError();
  $("identify-result").hidden = true;
  try {
    const ops = readProof($("identify-input").value);
    let text;
    try { text = `"${decodeMemberMessage(ops.message)}"`; } catch (err) { text = `Not a member message: ${err.message}`; }
    const contextText = new TextDecoder().decode(ops.context);
    $("id-message").textContent = text + (contextText === CONTEXT_TEXT ? "" : ` · context "${contextText}", not "${CONTEXT_TEXT}"`);
    $("id-root").textContent = ops.root;

    const { pathOk, signatureOk } = runChecks(ops);
    const checks = $("id-checks");
    checks.replaceChildren(
      el("div", { class: pathOk ? "ok-text" : "bad-text", text: pathOk
        ? "Merkle path: leads from the key to the root"
        : "Merkle path: does not lead to the root, so assert.eq fails and the transaction is rejected" }),
      el("div", { class: signatureOk ? "ok-text" : "bad-text", text: signatureOk
        ? "falcon512.verify: true"
        : "falcon512.verify: false. The program outputs false but the transaction is still accepted" }),
    );

    const matches = findRoot(loadRegistries(), ops.root);
    const members = $("id-members");
    if (matches.length === 1) {
      const { registry, version } = matches[0];
      const when = `its root after ${plural(version, "key")}, of ${registry.members.length} now`;
      const candidates = `One of its first ${plural(version, "key")}: ${registry.members.slice(0, version).map((m) => m.label).join(", ")}.`;
      if (!pathOk) {
        $("id-registry").textContent = `The root is "${registry.name}"'s, ${when}, but the Merkle path does not lead to it. The transaction is rejected, so it shows nothing.`;
        members.textContent = "No one: the proof fails.";
      } else if (!signatureOk) {
        $("id-registry").textContent = `A key in "${registry.name}" sent it (${when}), but its signature does not verify: the output is false.`;
        members.textContent = candidates;
      } else {
        $("id-registry").textContent = `A member of "${registry.name}" signed. The root is ${when}.`;
        members.textContent = candidates;
      }
    } else if (matches.length === 0) {
      $("id-registry").textContent = "No registry in this browser has this root. Without a trusted root history, the proof shows only that some tree holds the key.";
      members.textContent = "Unknown";
    } else {
      $("id-registry").textContent = `The root belongs to ${matches.length} registries, which should not happen.`;
      members.textContent = "Unknown";
    }

    const ok = pathOk && signatureOk && matches.length === 1;
    setBadge($("identify-status"), ok ? "Identified" : pathOk ? "Not identified" : "Rejected", ok ? "ok" : "bad");
    $("identify-result").hidden = false;
  } catch (err) {
    setBadge($("identify-status"), "Rejected", "bad");
    showError(err);
  }
}

// ---------- wiring ----------
export function initRegistry(keyGetter) {
  getKey = keyGetter;
  $("program-source").value = programSource();
  $("registry-name").addEventListener("input", renderNameCount);
  $("registry-name").addEventListener("keydown", (e) => { if (e.key === "Enter") onCreate(); });
  $("create-registry").addEventListener("click", onCreate);
  $("load-example").addEventListener("click", onLoadExample);
  $("member-registry").addEventListener("change", renderVersions);
  $("member-version").addEventListener("change", renderAnonymity);
  $("member-text").addEventListener("input", renderTextCount);
  $("member-sign").addEventListener("click", onMemberSign);
  $("member-download").addEventListener("click", () => {
    if (lastProof) download(`membership-proof-${lastProof.inputs.signature.slice(2, 10)}.json`, lastProof);
  });
  $("member-identify").addEventListener("click", () => {
    if (!lastProof) return;
    $("identify-input").value = JSON.stringify(lastProof, null, 2);
    onIdentify();
    $("identify-card").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("identify").addEventListener("click", onIdentify);
  $("identify-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file) return;
    $("identify-input").value = await file.text();
    onIdentify();
  });
  if (!$("member-text").value) $("member-text").value = EXAMPLE_MESSAGE;
  renderNameCount();
  renderTextCount();
  render();
}

/** Call when the page's key changes. */
export function keyChanged() {
  lastProof = null;
  $("member-result").hidden = true;
  setBadge($("member-status"), "Not signed");
  render();
}
