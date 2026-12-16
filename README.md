# Falcon guardian key page

Browser pages for the Falcon hackathon ("Backend and web page" workstream). They generate a Falcon-512 key locally and sign data in the exact operand format of snarkVM's `falcon512.verify`.

- `falcon-wasm/`: Rust crate wrapping the Poseidon-hashed FN-DSA from `snarkVM-wasbad/algorithms/fn-dsa` pinned to `staging` at `05c2d6c7c` on GitHub, compiled to WebAssembly.
- `web/`: static pages; `web/pkg/` is the built wasm, committed so the pages run without Rust.
  - `index.html` / `app.js`: generate, import or download the key; sign and verify a raw 32-byte message under an all-zero context; export a test vector.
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
- The public key hash for `register_guardian(key_hash: field)`: the hash function isn't specified in I4.
