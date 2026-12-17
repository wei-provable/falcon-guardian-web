/* tslint:disable */
/* eslint-disable */

/**
 * A freshly generated Falcon-512 key pair.
 */
export class FalconKeyPair {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The public key, 897 bytes.
     */
    readonly publicKey: Uint8Array;
    /**
     * The private signing key. It must stay in the browser.
     */
    readonly signingKey: Uint8Array;
}

/**
 * A Merkle path, as the `merkle_proof` struct of `falcon512_verify_member.aleo`.
 */
export class MerkleProof {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Whether the node at each level is a right child, from the leaf up (1 or 0).
     */
    readonly leafIndexBits: Uint8Array;
    /**
     * The siblings from the leaf up, as `field` literals.
     */
    readonly siblings: string[];
}

/**
 * Generates a new Falcon-512 key pair from the platform's secure randomness.
 */
export function generate_keypair(): FalconKeyPair;

/**
 * Returns the leaf of a public key in a registry: `hash.psd8.raw` of its 897 bytes.
 */
export function key_leaf(public_key: Uint8Array | number[]): string;

/**
 * Recomputes the public key from a signing key, for keys loaded from storage.
 */
export function public_key_from_signing_key(signing_key: Uint8Array | number[]): Uint8Array;

export function public_key_size(): number;

export function registry_depth(): number;

export function registry_name_max(): number;

/**
 * Returns the Merkle path of the leaf at `index` in the registry with `leaves`.
 */
export function registry_proof(leaves: string[], index: number): MerkleProof;

/**
 * Returns the root of the registry with `leaves` (tag first, then keys in order of insertion).
 */
export function registry_root(leaves: string[]): string;

/**
 * Returns the tag of the registry `name`, which fills leaf 0: `hash.psd2.raw` of its UTF-8 bytes.
 */
export function registry_tag(name: string): string;

/**
 * Returns the root that a Merkle path leads to from `leaf`, as the program computes it.
 */
export function root_from_path(leaf: string, siblings: string[], leaf_index_bits: Uint8Array | number[]): string;

/**
 * Signs a 32-byte message under a 16-byte context. Returns a 666-byte signature.
 */
export function sign(signing_key: Uint8Array | number[], message: Uint8Array | number[], context: Uint8Array | number[]): Uint8Array;

export function signature_size_bytes(): number;

export function signing_key_size(): number;

/**
 * Verifies like `falcon512.verify signature public_key message context`.
 */
export function verify(signature: Uint8Array | number[], public_key: Uint8Array | number[], message: Uint8Array | number[], context: Uint8Array | number[]): boolean;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_falconkeypair_free: (a: number, b: number) => void;
    readonly __wbg_merkleproof_free: (a: number, b: number) => void;
    readonly falconkeypair_publicKey: (a: number) => [number, number];
    readonly falconkeypair_signingKey: (a: number) => [number, number];
    readonly generate_keypair: () => number;
    readonly key_leaf: (a: number, b: number) => [number, number, number, number];
    readonly merkleproof_leafIndexBits: (a: number) => [number, number];
    readonly merkleproof_siblings: (a: number) => [number, number];
    readonly public_key_from_signing_key: (a: number, b: number) => [number, number, number, number];
    readonly public_key_size: () => number;
    readonly registry_depth: () => number;
    readonly registry_name_max: () => number;
    readonly registry_proof: (a: number, b: number, c: number) => [number, number, number];
    readonly registry_root: (a: number, b: number) => [number, number, number, number];
    readonly registry_tag: (a: number, b: number) => [number, number, number, number];
    readonly root_from_path: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly sign: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly signature_size_bytes: () => number;
    readonly signing_key_size: () => number;
    readonly verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __externref_drop_slice: (a: number, b: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
