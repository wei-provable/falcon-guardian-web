# Falcon guardian key page

Browser pages for the Falcon hackathon ("Backend and web page" workstream). They generate a Falcon-512 key locally and sign data in the exact operand format of snarkVM's `falcon512.verify`.

- `falcon-wasm/`: Rust crate wrapping the Poseidon-hashed FN-DSA from `snarkVM-wasbad/algorithms/fn-dsa` pinned to `staging` at `6add43e8f` on GitHub, compiled to WebAssembly. `src/registry.rs` builds key registries with Aleo's `hash.psd2/psd4/psd8`.
- `web/`: static pages; `web/pkg/` is the built wasm, committed so the pages run without Rust.
  - `index.html` / `app.js`: generate, import or download the key; export a test vector (a random 32-byte message signed under an all-zero context). Signing is on the Sign a form page.
  - `registry.js` / `member.js` (on the Key page): key registries, signing as a registry member, and identifying the registry. See below.
  - `form.html` / `form.js`: fill in a form (name, date) and sign it with the key saved in this browser. "Verify this form" opens it on the Verify page.
  - `verify.html` / `verify.js`: verify any signed form; needs no key.
  - `message.js`: the form's message encoding and the shared format and context constants.

## falcon512.verify operands

`falcon512.verify r0 r1 r2 r3 into r4`, each a one-dimensional `u8` array of exact length
(`synthesizer/program/src/logic/instruction/operation/falcon_verify.rs`, on `staging` since PR #2):

| Operand | Size | Notes |
| --- | --- | --- |
| r0 signature | 666 bytes | |
| r1 public key | 897 bytes | |
| r2 message | 32 bytes | signed as is (`HASH_ID_RAW`); size is a placeholder in core |
| r3 context | 16 bytes | domain separation; size is a placeholder in core |

The signing key is 1313 bytes and stays in the browser. Keys and signatures from standard Falcon or crates.io `fn-dsa` do not verify with this opcode, and keys from the page's first version (1345 bytes) can't be used.

## Signed forms

A signed form is JSON with the four operands as hex, at their exact sizes:

```json
{
  "format": "falcon-signed-form/v3",
  "algorithm": "...",
  "fields": { "name": "Test Signer", "date": "2026-12-16" },
  "operands": { "signature": "<666 B>", "publicKey": "<897 B>", "message": "<32 B>", "context": "<16 B>" }
}
```

- `context` = ASCII `aleo-falcon-form` (16 bytes).
- Verifying runs the same check as the opcode on the operands, then decodes `message` strictly and checks it equals `fields`.

### Message layout (v3, [web/message.js](web/message.js))

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | tag `0x01`: Falcon form, name + date, layout v3 |
| 1 | 2 | year, big-endian u16, 1..9999 |
| 3 | 1 | month, 1..12 |
| 4 | 1 | day, must exist in that month |
| 5 | 1 | name length L in bytes, 1..26 |
| 6 | L | name: UTF-8, Unicode NFC, trimmed, no control or bidi-control characters |
| 6+L | 26−L | padding, all `0x00` |

Each form has exactly one encoding, and the decoder accepts only that encoding: any other tag, an impossible date, a bad length, invalid or non-NFC UTF-8, or a non-zero padding byte is rejected. Unit tests: `node --test tests/`.

## Key registries

The Key page recreates snarkVM-wasbad's `test_falcon512_verify_member_of_registries_at_v25`
(`synthesizer/src/vm/tests/test_v25/falcon512_verify.rs`). A member proves that a key in a registry signed a message,
without showing which key. A verifier who knows the registries' root histories learns which registry signed, and how
many keys it had, but not which key.

- **Registry:** a depth-10 Merkle tree (1,024 leaves). Leaf 0 is the tag, `hash.psd2.raw` of the name's bytes, so
  registries never share a root. Each key's leaf is `hash.psd8.raw` of its 897 bytes; parents are `hash.psd4.raw` of
  `[left, right]`; unused leaves are zero. Keys are added in order, and the root after every insertion is kept.
  Registries live in this browser's local storage only.
- **Load the test's example:** the test's three registries with three keys each; your key is the second oncologist.
  The other keys are random, so roots differ from the test's run, but the hashing is the same.
- **Sign as a member:** pick a registry and a root (the latest hides you best: an older root shows you're one of the
  keys added before it). The page signs a member message and outputs the six inputs of
  `falcon512_verify_member.aleo/verify`, and the program's source.
- **Identify:** paste a membership proof. The page runs the program's two checks with the file's private inputs (a real
  verifier trusts the zero-knowledge proof instead) and looks the root up in every registry it knows.

The program outputs the signature check instead of asserting it: a transaction with a bad signature is accepted and
outputs `false`. A vault built on it must assert the output. Nothing on chain ties a root to a registry either; a
verifier needs a trusted root history.

### Member message (32 bytes, [web/member.js](web/member.js))

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | tag `0x02`: registry member message, layout v1 (never a signed form) |
| 1 | 1 | text length L in bytes, 1..30 |
| 2 | L | text: UTF-8, Unicode NFC, trimmed, no control or bidi-control characters |
| 2+L | 30−L | padding, all `0x00` |

Context: ASCII `falcon-member-v1` (16 bytes). A membership proof file (`falcon-member-proof/v1`) holds all six inputs,
including the private ones: it is what the signer submits, not what others see. It never names the registry.

### How it was checked

- Rust tests compare every hash with snarkVM's `MainnetV0::hash_psd2/4/8` over `Plaintext::to_fields_raw`, and the tree
  with the test's `falcon512_key_tree`.
- A page-made proof was run through snarkVM's own `Process` (authorize and evaluate, no proving) with the page's
  program source: `true` as made, `false` with a flipped signature byte, and rejected with a flipped path bit or another
  root. The page's registries were rebuilt with the test's helper code and all tags and roots matched.

## Run

The built wasm is committed, so only Python is needed:

```bash
python3 serve.py
```

Then open http://127.0.0.1:8787. `serve.py` turns off browser caching so edits show on reload.

## Build

Needs Rust with the `wasm32-unknown-unknown` target, `wasm-pack` and Node. `build.sh` runs the Rust tests, rebuilds `web/pkg` and runs the Node tests (`node --test tests/`). On macOS with Homebrew's keg-only rustup, `build.sh` puts it on PATH.

```bash
./build.sh
```

`fn-dsa` comes from `ProvableHQ/snarkVM-wasbad` at a pinned commit. To try unpushed snarkVM changes, point it at a local clone in `falcon-wasm/Cargo.toml`:

```toml
fn-dsa = { path = "../../snarkVM-wasbad/algorithms/fn-dsa/fn-dsa" }
```

Keys made by the pages stay in the browser. Downloaded key files and test vectors contain private keys; `.gitignore` excludes their default names, but never commit them.

## Not done yet

- Register, deposit and withdraw through the backend (I7), which doesn't exist yet.
- The withdrawal message layout (I3) isn't written yet.
- The public key hash for `register_guardian(key_hash: field)`: I4 doesn't specify it. The registry uses `hash.psd8.raw` of the key bytes, as snarkVM's test does.
- Registries are local to one browser. Sharing them, or keeping their roots on chain, isn't built.
