/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const __wbg_falconkeypair_free: (a: number, b: number) => void;
export const falconkeypair_publicKey: (a: number) => [number, number];
export const falconkeypair_signingKey: (a: number) => [number, number];
export const generate_keypair: () => number;
export const public_key_from_signing_key: (a: number, b: number) => [number, number, number, number];
export const public_key_size: () => number;
export const sign: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
export const signature_size_bytes: () => number;
export const signing_key_size: () => number;
export const verify: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number, number];
export const __wbindgen_exn_store: (a: number) => void;
export const __externref_table_alloc: () => number;
export const __wbindgen_externrefs: WebAssembly.Table;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_start: () => void;
