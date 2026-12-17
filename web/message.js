// The 32-byte message operand of falcon512.verify for a signed form (layout v3).
//
//   offset  size  field
//   0       1     tag: 0x01 = "Falcon form, name + date, layout v3"
//   1       2     year, big-endian u16 (1..9999)
//   3       1     month (1..12)
//   4       1     day (1..31, must exist in that month)
//   5       1     name length L in bytes (1..26)
//   6       L     name, UTF-8, Unicode NFC, no control or bidi-control characters, no surrounding spaces
//   6+L     26-L  padding, all 0x00
//
// Every form has exactly one encoding, and every accepted 32-byte message decodes to exactly one form:
// the decoder rejects any other tag, an impossible date, a bad length, invalid or non-canonical UTF-8,
// and any non-zero padding byte.

/** The signed-form JSON format and the falcon512.verify context it signs under. */
export const FORMAT = "falcon-signed-form/v3";
export const ALGORITHM = "falcon512.verify: Falcon-512, Poseidon-hashed FN-DSA (snarkVM-wasbad 6add43e8f)";
export const CONTEXT_TEXT = "aleo-falcon-form";
export const CONTEXT = new TextEncoder().encode(CONTEXT_TEXT); // exactly 16 bytes

/** sessionStorage key used to hand a just-signed form to the Verify page. */
export const HANDOFF_KEY = "falcon-signed-form-handoff";

export const MESSAGE_SIZE = 32;
export const TAG = 0x01;
const HEADER_SIZE = 6;
export const NAME_MAX = MESSAGE_SIZE - HEADER_SIZE; // 26

// Bidirectional controls that can make text display differently from its bytes.
const BIDI_CONTROLS = /[؜‎‏‪-‮⁦-⁩]/u;
const CONTROL = /\p{Cc}/u;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

const utf8 = (s) => new TextEncoder().encode(s);

/**
 * Puts typed text in canonical form (NFC, trimmed) and rejects characters that can't be signed safely.
 * `label` names the field in errors, such as "Name"; `max` is the limit in UTF-8 bytes.
 */
export function canonicalText(raw, label, max) {
  const lower = label.toLowerCase();
  if (LONE_SURROGATE.test(raw)) throw new Error(`The ${lower} contains an invalid character.`);
  const text = raw.normalize("NFC").trim();
  if (!text) throw new Error(`Fill in "${label}".`);
  if (CONTROL.test(text)) throw new Error(`The ${lower} can't contain control characters such as tabs or line breaks.`);
  if (BIDI_CONTROLS.test(text)) throw new Error(`The ${lower} can't contain text-direction control characters.`);
  const length = utf8(text).length;
  if (length > max) throw new Error(`The ${lower} is ${length} bytes in UTF-8; the limit is ${max}.`);
  return text;
}

/** Puts a typed name in canonical form (NFC, trimmed) and rejects characters that can't be signed safely. */
export const canonicalName = (raw) => canonicalText(raw, "Name", NAME_MAX);

/** Parses "YYYY-MM-DD" into numbers, rejecting dates that don't exist. */
export function parseDate(date) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) throw new Error("The date must be YYYY-MM-DD.");
  const [year, month, day] = [Number(m[1]), Number(m[2]), Number(m[3])];
  checkDate(year, month, day);
  return { year, month, day };
}

function checkDate(year, month, day) {
  const d = new Date(Date.UTC(2000, month - 1, day));
  d.setUTCFullYear(year);
  const exists = d.getUTCFullYear() === year && d.getUTCMonth() === month - 1 && d.getUTCDate() === day;
  if (year < 1 || year > 9999 || !exists) throw new Error(`${formatDate(year, month, day)} is not a valid date.`);
}

const formatDate = (year, month, day) =>
  `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;

/** Encodes a form as the 32-byte message. The name must already be canonical. */
export function encodeMessage({ name, date }) {
  if (name !== canonicalName(name)) throw new Error("The name is not in canonical form.");
  const { year, month, day } = parseDate(date);
  const nameBytes = utf8(name);
  const out = new Uint8Array(MESSAGE_SIZE); // starts all zero: the padding
  out[0] = TAG;
  out[1] = year >> 8;
  out[2] = year & 0xff;
  out[3] = month;
  out[4] = day;
  out[5] = nameBytes.length;
  out.set(nameBytes, HEADER_SIZE);
  return out;
}

/** Decodes a 32-byte message, accepting only the canonical encoding of a form. */
export function decodeMessage(bytes) {
  if (bytes.length !== MESSAGE_SIZE) throw new Error(`The message must be ${MESSAGE_SIZE} bytes; it is ${bytes.length}.`);
  if (bytes[0] !== TAG) throw new Error(`Unknown message tag 0x${bytes[0].toString(16).padStart(2, "0")}; expected 0x01.`);
  const year = (bytes[1] << 8) | bytes[2];
  const [month, day, length] = [bytes[3], bytes[4], bytes[5]];
  checkDate(year, month, day);
  if (length < 1 || length > NAME_MAX) throw new Error(`The name length ${length} is outside 1..${NAME_MAX}.`);
  let name;
  try {
    name = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(HEADER_SIZE, HEADER_SIZE + length));
  } catch {
    throw new Error("The name bytes are not valid UTF-8.");
  }
  let canonical;
  try { canonical = canonicalName(name); } catch (err) { throw new Error(`The signed name is not allowed: ${err.message}`); }
  if (canonical !== name) throw new Error("The signed name is not in canonical form (NFC, no surrounding spaces).");
  const padding = bytes.subarray(HEADER_SIZE + length);
  const bad = padding.findIndex((b) => b !== 0);
  if (bad !== -1) throw new Error(`Padding byte ${HEADER_SIZE + length + bad} is not zero.`);
  return { name, date: formatDate(year, month, day) };
}

/** A readable breakdown of a message's fields, for display. */
export function describeMessage(bytes) {
  const hex = (a, b) => Array.from(bytes.subarray(a, b), (x) => x.toString(16).padStart(2, "0")).join("");
  const length = bytes[5];
  const end = HEADER_SIZE + length;
  return [
    `tag      ${hex(0, 1)}`,
    `year     ${hex(1, 3)}  (${(bytes[1] << 8) | bytes[2]})`,
    `month    ${hex(3, 4)}    (${bytes[3]})`,
    `day      ${hex(4, 5)}    (${bytes[4]})`,
    `length   ${hex(5, 6)}    (${length} bytes)`,
    `name     ${hex(HEADER_SIZE, end)}`,
    `padding  ${hex(end, MESSAGE_SIZE) || "(none)"}  (${MESSAGE_SIZE - end} zero bytes)`,
  ].join("\n");
}
