// Unit tests for registry member messages and Aleo inputs. Run: node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  aleoInputs,
  aleoMerkleProof,
  canonicalMessageText,
  CONTEXT,
  decodeMemberMessage,
  encodeMemberMessage,
  EXAMPLE_MESSAGE,
  findRoot,
  leavesAt,
  programSource,
  TEXT_MAX,
} from "../web/member.js";
import { decodeMessage } from "../web/message.js";

const enc = (text) => encodeMemberMessage(canonicalMessageText(text));
const hex = (b) => Buffer.from(b).toString("hex");

test("layout: tag 0x02, length, text, zero padding", () => {
  const m = enc(EXAMPLE_MESSAGE);
  assert.equal(m.length, 32);
  assert.equal(hex(m.subarray(0, 2)), "02" + "17");
  assert.equal(Buffer.from(m.subarray(2, 25)).toString("utf8"), EXAMPLE_MESSAGE);
  assert.ok(m.subarray(25).every((b) => b === 0));
  assert.equal(CONTEXT.length, 16);
});

test("round trip, and a member message is never a signed form", () => {
  for (const text of ["x", "x".repeat(TEXT_MAX), "李小龍", EXAMPLE_MESSAGE]) {
    const m = enc(text);
    assert.equal(decodeMemberMessage(m), text);
    assert.throws(() => decodeMessage(m), /tag/);
  }
});

test("rejects oversized or unsafe text, and every non-canonical message", () => {
  assert.throws(() => canonicalMessageText(""), /Fill in "Message"/);
  assert.throws(() => canonicalMessageText("x".repeat(TEXT_MAX + 1)), /limit is 30/);
  assert.throws(() => canonicalMessageText("a\tb"), /control/);
  const good = enc("benign");
  const bad = (mutate) => { const m = Uint8Array.from(good); mutate(m); return m; };
  assert.throws(() => decodeMemberMessage(good.subarray(0, 31)), /32 bytes/);
  assert.throws(() => decodeMemberMessage(bad((m) => { m[0] = 0x01; })), /tag/);
  assert.throws(() => decodeMemberMessage(bad((m) => { m[1] = 0; })), /length 0/);
  assert.throws(() => decodeMemberMessage(bad((m) => { m[1] = 31; })), /length 31/);
  assert.throws(() => decodeMemberMessage(bad((m) => { m[31] = 1; })), /Padding byte 31/);
  assert.throws(() => decodeMemberMessage(bad((m) => { m[2] = 0xff; })), /UTF-8/);
});

test("leaves and root lookup follow insertion versions", () => {
  const registry = { tag: "1field", members: [{ leaf: "2field" }, { leaf: "3field" }], roots: ["10field", "11field", "12field"] };
  assert.deepEqual(leavesAt(registry, 0), ["1field"]);
  assert.deepEqual(leavesAt(registry, 2), ["1field", "2field", "3field"]);
  const other = { tag: "5field", members: [], roots: ["20field"] };
  assert.deepEqual(findRoot([registry, other], "11field").map((m) => m.version), [1]);
  assert.equal(findRoot([registry, other], "20field")[0].registry, other);
  assert.deepEqual(findRoot([registry, other], "99field"), []);
});

test("Aleo inputs are in the program's order and syntax", () => {
  const inputs = aleoInputs({
    signature: [1, 2], publicKey: [3], message: [4], context: [5], root: "7field",
    merkleProof: { siblings: ["8field", "9field"], leafIndexBits: [1, 0] },
  });
  assert.deepEqual(inputs.slice(0, 5), ["[1u8, 2u8]", "[3u8]", "[4u8]", "[5u8]", "7field"]);
  assert.equal(inputs[5], "{ siblings: [8field, 9field], leaf_index_bits: [true, false] }");
  assert.equal(aleoMerkleProof({ siblings: [], leafIndexBits: [] }), "{ siblings: [], leaf_index_bits: [] }");
});

test("program source matches the snarkVM test's program", () => {
  const src = programSource();
  assert.match(src, /^program falcon512_verify_member\.aleo;/);
  assert.match(src, /call merkle_parent r6 r5\.siblings\[0u32\] r5\.leaf_index_bits\[0u32\] into r7;/);
  assert.match(src, /call merkle_parent r15 r5\.siblings\[9u32\] r5\.leaf_index_bits\[9u32\] into r16;/);
  assert.match(src, /assert\.eq r16 r4;\n    falcon512\.verify r0 r1 r2 r3 into r17;\n    output r17 as boolean\.public;/);
});
