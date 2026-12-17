// Signing as a member of a key registry, for the program `falcon512_verify_member.aleo` from snarkVM-wasbad's
// test_falcon512_verify_member_of_registries_at_v25 (synthesizer/src/vm/tests/test_v25/falcon512_verify.rs).
//
// The program's `verify` function takes:
//   r0 signature      [u8; 666]     private
//   r1 public key     [u8; 897]     private
//   r2 message        [u8; 32]      public
//   r3 context        [u8; 16]      public
//   r4 registry root  field         public
//   r5 Merkle path    merkle_proof  private  { siblings: [field; 10], leaf_index_bits: [boolean; 10] }
// It asserts that the path leads from hash.psd8.raw(public key) to the root, then outputs falcon512.verify's
// result as a public boolean. A transaction with an invalid signature is accepted and outputs false.
//
// Member message (32 bytes), tag 0x02 so it can never be read as a signed form (tag 0x01):
//   offset  size  field
//   0       1     tag: 0x02 = "registry member message, layout v1"
//   1       1     text length L in bytes (1..30)
//   2       L     text, UTF-8, Unicode NFC, no control or bidi-control characters, no surrounding spaces
//   2+L     30-L  padding, all 0x00

import { canonicalText, MESSAGE_SIZE } from "./message.js";

export const PROOF_FORMAT = "falcon-member-proof/v1";
export const PROGRAM_ID = "falcon512_verify_member.aleo";
export const FUNCTION_NAME = "verify";
export const TREE_DEPTH = 10;
/** Keys a registry can hold: leaf 0 is the tag. */
export const CAPACITY = (1 << TREE_DEPTH) - 1;
export const NAME_MAX = 64;
export const REGISTRY_STORAGE_KEY = "falcon-key-registries-v1";

export const CONTEXT_TEXT = "falcon-member-v1";
export const CONTEXT = new TextEncoder().encode(CONTEXT_TEXT); // exactly 16 bytes

export const MEMBER_TAG = 0x02;
const HEADER_SIZE = 2;
export const TEXT_MAX = MESSAGE_SIZE - HEADER_SIZE; // 30

/** The registries of snarkVM's test, with three keys each. */
export const EXAMPLE_REGISTRIES = [
  "United Airlines customer service",
  "US Board Certified Oncologists",
  "US Board Certified Ophthalmologists",
];
/** The test's signer is the second oncologist, and its message. */
export const EXAMPLE_SIGNER = { registry: "US Board Certified Oncologists", member: 1 };
export const EXAMPLE_MESSAGE = "Second opinion: benign.";

export const canonicalMessageText = (raw) => canonicalText(raw, "Message", TEXT_MAX);
export const canonicalRegistryName = (raw) => canonicalText(raw, "Registry name", NAME_MAX);

/** Encodes member message text as the 32-byte message. The text must already be canonical. */
export function encodeMemberMessage(text) {
  if (text !== canonicalMessageText(text)) throw new Error("The message is not in canonical form.");
  const bytes = new TextEncoder().encode(text);
  const out = new Uint8Array(MESSAGE_SIZE); // starts all zero: the padding
  out[0] = MEMBER_TAG;
  out[1] = bytes.length;
  out.set(bytes, HEADER_SIZE);
  return out;
}

/** Decodes a 32-byte member message, accepting only its canonical encoding. */
export function decodeMemberMessage(bytes) {
  if (bytes.length !== MESSAGE_SIZE) throw new Error(`The message must be ${MESSAGE_SIZE} bytes; it is ${bytes.length}.`);
  const tag = bytes[0].toString(16).padStart(2, "0");
  if (bytes[0] !== MEMBER_TAG) throw new Error(`Unknown message tag 0x${tag}; expected 0x02.`);
  const length = bytes[1];
  if (length < 1 || length > TEXT_MAX) throw new Error(`The text length ${length} is outside 1..${TEXT_MAX}.`);
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(HEADER_SIZE, HEADER_SIZE + length));
  } catch {
    throw new Error("The message text is not valid UTF-8.");
  }
  let canonical;
  try { canonical = canonicalMessageText(text); } catch (err) { throw new Error(`The signed text is not allowed: ${err.message}`); }
  if (canonical !== text) throw new Error("The signed text is not in canonical form (NFC, no surrounding spaces).");
  const bad = bytes.subarray(HEADER_SIZE + length).findIndex((b) => b !== 0);
  if (bad !== -1) throw new Error(`Padding byte ${HEADER_SIZE + length + bad} is not zero.`);
  return text;
}

// ---------- registries (plain objects, stored as JSON) ----------
// { name, tag, members: [{ label, leaf, fingerprint, addedAt }], roots: [root after 0 keys, after 1, ...] }

/** The leaves after `version` insertions: the tag, then the first `version` keys. */
export const leavesAt = (registry, version) => [registry.tag, ...registry.members.slice(0, version).map((m) => m.leaf)];

/** Every (registry, version) whose root is `root`. */
export function findRoot(registries, root) {
  return registries.flatMap((registry) =>
    registry.roots.flatMap((candidate, version) => (candidate === root ? [{ registry, version }] : [])),
  );
}

// ---------- Aleo values ----------

export const aleoBytes = (bytes) => `[${Array.from(bytes, (b) => `${b}u8`).join(", ")}]`;

export const aleoMerkleProof = ({ siblings, leafIndexBits }) =>
  `{ siblings: [${siblings.join(", ")}], leaf_index_bits: [${leafIndexBits.map((b) => String(!!b)).join(", ")}] }`;

/** The six inputs of `verify`, in order, as Aleo literals. */
export const aleoInputs = ({ signature, publicKey, message, context, root, merkleProof }) => [
  aleoBytes(signature),
  aleoBytes(publicKey),
  aleoBytes(message),
  aleoBytes(context),
  root,
  aleoMerkleProof(merkleProof),
];

/** The source of `falcon512_verify_member.aleo`, as snarkVM's test builds it. */
export function programSource() {
  const path = Array.from({ length: TREE_DEPTH }, (_, level) =>
    `    call merkle_parent r${6 + level} r5.siblings[${level}u32] r5.leaf_index_bits[${level}u32] into r${7 + level};\n`,
  ).join("");
  const root = 6 + TREE_DEPTH;
  const isValid = root + 1;
  return `program ${PROGRAM_ID};

// The siblings of the path from a leaf to the root, and the bits of the leaf index from the leaf up.
struct merkle_proof:
    siblings as [field; ${TREE_DEPTH}u32];
    leaf_index_bits as [boolean; ${TREE_DEPTH}u32];

// Returns the parent of the node \`r0\` and its sibling \`r1\`, where \`r2\` is whether \`r0\` is a right child.
closure merkle_parent:
    input r0 as field;
    input r1 as field;
    input r2 as boolean;
    ternary r2 r1 r0 into r3;
    ternary r2 r0 r1 into r4;
    cast r3 r4 into r5 as [field; 2u32];
    hash.psd4.raw r5 into r6 as field;
    output r6 as field;

function verify:
    input r0 as [u8; 666u32].private;
    input r1 as [u8; 897u32].private;
    input r2 as [u8; 32u32].public;
    input r3 as [u8; 16u32].public;
    input r4 as field.public;
    input r5 as merkle_proof.private;
    // The leaf of a public key is the hash of its bytes.
    hash.psd8.raw r1 into r6 as field;
${path}    assert.eq r${root} r4;
    falcon512.verify r0 r1 r2 r3 into r${isValid};
    output r${isValid} as boolean.public;

constructor:
    assert.eq true true;
`;
}
