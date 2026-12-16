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
 * Generates a new Falcon-512 key pair from the platform's secure randomness.
 */
export function generate_keypair(): FalconKeyPair;

/**
 * Recomputes the public key from a signing key, for keys loaded from storage.
 */
export function public_key_from_signing_key(signing_key: Uint8Array | number[]): Uint8Array;

export function public_key_size(): number;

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
    readonly falconkeypair_publicKey: (a: number) => [number, number];
    readonly falconkeypair_signingKey: (a: number) => [number, number];
    readonly generate_keypair: () => number;
    readonly public_key_from_signing_key: (a: number, b: number) => [number, number, number, number];
    readonly public_key_size: () => number;
    readonly sign: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly signature_size_bytes: () => number;
    readonly signing_key_size: () => number;
    readonly verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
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
