// Unit tests for the form message encoding. Run: node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalName, decodeMessage, encodeMessage, MESSAGE_SIZE, NAME_MAX } from "../web/message.js";

const enc = (name, date = "2026-12-16") => encodeMessage({ name: canonicalName(name), date });
const hex = (b) => Buffer.from(b).toString("hex");

test("layout: tag, big-endian year, month, day, length, name, zero padding", () => {
  const m = enc("Zoë Ångström");
  assert.equal(m.length, MESSAGE_SIZE);
  assert.equal(hex(m.subarray(0, 6)), "01" + "07ea" + "0c" + "10" + "0f");
  assert.equal(Buffer.from(m.subarray(6, 21)).toString("utf8"), "Zoë Ångström");
  assert.ok(m.subarray(21).every((b) => b === 0));
});

test("round trip", () => {
  for (const [name, date] of [["A", "0001-01-01"], ["x".repeat(NAME_MAX), "9999-12-31"], ["李小龍", "2024-02-29"], ["Zoë Ångström", "2026-12-16"]]) {
    assert.deepEqual(decodeMessage(enc(name, date)), { name, date });
  }
});

test("composed and decomposed accents give the same bytes", () => {
  assert.equal(hex(enc("Zoë")), hex(enc("Zoë")));
});

test("surrounding spaces are trimmed", () => {
  assert.equal(hex(enc("  Ada  ")), hex(enc("Ada")));
});

test("rejects unsafe or oversized names", () => {
  assert.throws(() => canonicalName(""), /Fill in/);
  assert.throws(() => canonicalName("   "), /Fill in/);
  assert.throws(() => canonicalName("A\u0000B"), /control/);
  assert.throws(() => canonicalName("A\nB"), /control/);
  assert.throws(() => canonicalName("evil‮txt"), /direction/);
  assert.throws(() => canonicalName("\uD800x"), /invalid character/);
  assert.throws(() => canonicalName("x".repeat(NAME_MAX + 1)), /limit is 26/);
  assert.throws(() => canonicalName("é".repeat(14)), /28 bytes/);
});

test("rejects impossible dates", () => {
  for (const date of ["2026-13-01", "2026-02-29", "2026-04-31", "2026-00-10", "0000-01-01", "2026-1-1", "26-12-16"]) {
    assert.throws(() => enc("Ada", date), /date/, date);
  }
});

test("decoder rejects every non-canonical message", () => {
  const good = enc("Ada");
  const bad = (mutate) => { const m = Uint8Array.from(good); mutate(m); return m; };
  assert.throws(() => decodeMessage(good.subarray(0, 31)), /32 bytes/);
  assert.throws(() => decodeMessage(bad((m) => { m[0] = 0x02; })), /tag/);
  assert.throws(() => decodeMessage(bad((m) => { m[3] = 13; })), /valid date/);
  assert.throws(() => decodeMessage(bad((m) => { m[5] = 0; })), /length 0/);
  assert.throws(() => decodeMessage(bad((m) => { m[5] = 27; })), /length 27/);
  assert.throws(() => decodeMessage(bad((m) => { m[31] = 1; })), /Padding byte 31/);
  assert.throws(() => decodeMessage(bad((m) => { m[5] = 4; })), /Padding|not allowed|control/); // length grabs a 0x00
  assert.throws(() => decodeMessage(bad((m) => { m[6] = 0xff; })), /UTF-8/);
  // A decomposed accent signed directly (bypassing the encoder) is refused.
  const nfd = new TextEncoder().encode("Zoë");
  const m = Uint8Array.from(good); m[5] = nfd.length; m.fill(0, 6); m.set(nfd, 6);
  assert.throws(() => decodeMessage(m), /canonical/);
});

test("different forms never share a message", () => {
  const seen = new Map();
  for (const name of ["Ada", "Ada ", "Ad", "Ada ", "ADA", "Adá", "Ada Lovelace"]) {
    let n;
    try { n = canonicalName(name); } catch { continue; }
    for (const date of ["2026-12-16", "2026-12-17", "2025-12-16"]) {
      const key = hex(enc(n, date));
      const prev = seen.get(key);
      if (prev) assert.deepEqual(prev, { n, date });
      seen.set(key, { n, date });
    }
  }
});
