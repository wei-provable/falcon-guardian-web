//! Falcon-512 for the browser, matching snarkVM's `falcon512.verify`.
//!
//! Uses the Poseidon-hashed FN-DSA from snarkVM-wasbad (`algorithms/fn-dsa`), the variant the opcode
//! verifies with. Standard Falcon or FN-DSA signatures do not verify with it.
//!
//! `falcon512.verify r0 r1 r2 r3 into r4` operands, all `u8` arrays of exact length:
//! - r0 signature: 666 bytes
//! - r1 public key: 897 bytes
//! - r2 message: 32 bytes, signed as is (`HASH_ID_RAW`)
//! - r3 domain-separation context: 16 bytes
//!
//! The signing key (1313 bytes) never leaves the browser.
//!
//! The key registry (`registry`) builds the Merkle tree of public keys that snarkVM's test program
//! `falcon512_verify_member.aleo` proves membership in. Field elements cross into JavaScript as Aleo
//! literals, such as `123field`.

pub mod registry;

use std::str::FromStr;

use fn_dsa::{
    DomainContext, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512, SigningKey,
    SigningKey512, VerifyingKey, VerifyingKey512, sign_key_size, signature_size, vrfy_key_size,
};
use rand_core::OsRng;
use wasm_bindgen::prelude::*;

/// Size of the signing (private) key in bytes.
pub const SIGNING_KEY_SIZE: usize = sign_key_size(FN_DSA_LOGN_512);
/// Size of the public key in bytes (operand r1).
pub const PUBLIC_KEY_SIZE: usize = vrfy_key_size(FN_DSA_LOGN_512);
/// Size of a signature in bytes (operand r0).
pub const SIGNATURE_SIZE: usize = signature_size(FN_DSA_LOGN_512);
/// Size of the message in bytes (operand r2). Mirrors FALCON512_MESSAGE_SIZE_IN_BYTES.
pub const MESSAGE_SIZE: usize = 32;
/// Size of the domain-separation context in bytes (operand r3). Mirrors FALCON512_CONTEXT_SIZE_IN_BYTES.
pub const CONTEXT_SIZE: usize = 16;

/// A freshly generated Falcon-512 key pair.
#[wasm_bindgen]
pub struct FalconKeyPair {
    signing_key: Vec<u8>,
    public_key: Vec<u8>,
}

#[wasm_bindgen]
impl FalconKeyPair {
    /// The private signing key. It must stay in the browser.
    #[wasm_bindgen(getter, js_name = signingKey)]
    pub fn signing_key(&self) -> Vec<u8> {
        self.signing_key.clone()
    }

    /// The public key, 897 bytes.
    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }
}

/// Generates a new Falcon-512 key pair from the platform's secure randomness.
#[wasm_bindgen]
pub fn generate_keypair() -> FalconKeyPair {
    let mut signing_key = vec![0u8; SIGNING_KEY_SIZE];
    let mut public_key = vec![0u8; PUBLIC_KEY_SIZE];
    KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut OsRng, &mut signing_key, &mut public_key);
    FalconKeyPair { signing_key, public_key }
}

/// Recomputes the public key from a signing key, for keys loaded from storage.
#[wasm_bindgen]
pub fn public_key_from_signing_key(signing_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let sk = decode_signing_key(signing_key)?;
    let mut public_key = vec![0u8; PUBLIC_KEY_SIZE];
    sk.to_verifying_key(&mut public_key);
    Ok(public_key)
}

/// Signs a 32-byte message under a 16-byte context. Returns a 666-byte signature.
#[wasm_bindgen]
pub fn sign(signing_key: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, JsError> {
    check_len("message", message, MESSAGE_SIZE)?;
    check_len("context", context, CONTEXT_SIZE)?;
    let mut sk = decode_signing_key(signing_key)?;
    let mut signature = vec![0u8; SIGNATURE_SIZE];
    sk.sign(&mut OsRng, &DomainContext(context), &HASH_ID_RAW, message, &mut signature)
        .ok_or_else(|| JsError::new("signing failed: the signing key is invalid"))?;
    Ok(signature)
}

/// Verifies like `falcon512.verify signature public_key message context`.
#[wasm_bindgen]
pub fn verify(signature: &[u8], public_key: &[u8], message: &[u8], context: &[u8]) -> Result<bool, JsError> {
    check_len("signature", signature, SIGNATURE_SIZE)?;
    check_len("public key", public_key, PUBLIC_KEY_SIZE)?;
    check_len("message", message, MESSAGE_SIZE)?;
    check_len("context", context, CONTEXT_SIZE)?;
    let vk = VerifyingKey512::decode(public_key)
        .ok_or_else(|| JsError::new("the public key is not a valid Falcon-512 public key"))?;
    Ok(vk.verify(signature, &DomainContext(context), &HASH_ID_RAW, message))
}

#[wasm_bindgen]
pub fn signing_key_size() -> usize {
    SIGNING_KEY_SIZE
}

#[wasm_bindgen]
pub fn public_key_size() -> usize {
    PUBLIC_KEY_SIZE
}

#[wasm_bindgen]
pub fn signature_size_bytes() -> usize {
    SIGNATURE_SIZE
}

/// The longest registry name, in UTF-8 bytes.
pub const REGISTRY_NAME_MAX: usize = 64;

/// Returns the tag of the registry `name`, which fills leaf 0: `hash.psd2.raw` of its UTF-8 bytes.
#[wasm_bindgen]
pub fn registry_tag(name: &str) -> Result<String, JsError> {
    if name.is_empty() || name.len() > REGISTRY_NAME_MAX {
        return Err(JsError::new(&format!("a registry name is 1 to {REGISTRY_NAME_MAX} bytes, got {}", name.len())));
    }
    Ok(registry::registry_tag(name.as_bytes()).to_string())
}

/// Returns the leaf of a public key in a registry: `hash.psd8.raw` of its 897 bytes.
#[wasm_bindgen]
pub fn key_leaf(public_key: &[u8]) -> Result<String, JsError> {
    check_len("public key", public_key, PUBLIC_KEY_SIZE)?;
    Ok(registry::key_leaf(public_key).to_string())
}

/// Returns the root of the registry with `leaves` (tag first, then keys in order of insertion).
#[wasm_bindgen]
pub fn registry_root(leaves: Vec<String>) -> Result<String, JsError> {
    Ok(registry::root(&parse_fields("leaf", &leaves)?).map_err(|e| JsError::new(&e))?.to_string())
}

/// A Merkle path, as the `merkle_proof` struct of `falcon512_verify_member.aleo`.
#[wasm_bindgen]
pub struct MerkleProof {
    siblings: Vec<String>,
    leaf_index_bits: Vec<u8>,
}

#[wasm_bindgen]
impl MerkleProof {
    /// The siblings from the leaf up, as `field` literals.
    #[wasm_bindgen(getter)]
    pub fn siblings(&self) -> Vec<String> {
        self.siblings.clone()
    }

    /// Whether the node at each level is a right child, from the leaf up (1 or 0).
    #[wasm_bindgen(getter, js_name = leafIndexBits)]
    pub fn leaf_index_bits(&self) -> Vec<u8> {
        self.leaf_index_bits.clone()
    }
}

/// Returns the Merkle path of the leaf at `index` in the registry with `leaves`.
#[wasm_bindgen]
pub fn registry_proof(leaves: Vec<String>, index: usize) -> Result<MerkleProof, JsError> {
    let (siblings, bits) = registry::proof(&parse_fields("leaf", &leaves)?, index).map_err(|e| JsError::new(&e))?;
    Ok(MerkleProof {
        siblings: siblings.iter().map(ToString::to_string).collect(),
        leaf_index_bits: bits.into_iter().map(u8::from).collect(),
    })
}

/// Returns the root that a Merkle path leads to from `leaf`, as the program computes it.
#[wasm_bindgen]
pub fn root_from_path(leaf: &str, siblings: Vec<String>, leaf_index_bits: Vec<u8>) -> Result<String, JsError> {
    let leaf = parse_field("leaf", leaf)?;
    let siblings = parse_fields("sibling", &siblings)?;
    let bits = leaf_index_bits
        .into_iter()
        .map(|bit| match bit {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(JsError::new("a leaf index bit is 0 or 1")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(registry::root_from_path(leaf, &siblings, &bits).map_err(|e| JsError::new(&e))?.to_string())
}

#[wasm_bindgen]
pub fn registry_depth() -> usize {
    registry::TREE_DEPTH
}

#[wasm_bindgen]
pub fn registry_name_max() -> usize {
    REGISTRY_NAME_MAX
}

fn parse_field(name: &str, literal: &str) -> Result<fn_dsa_comm::poseidon::Field, JsError> {
    fn_dsa_comm::poseidon::Field::from_str(literal)
        .map_err(|_| JsError::new(&format!("the {name} is not a field literal: {literal}")))
}

fn parse_fields(name: &str, literals: &[String]) -> Result<Vec<fn_dsa_comm::poseidon::Field>, JsError> {
    literals.iter().map(|literal| parse_field(name, literal)).collect()
}

fn decode_signing_key(signing_key: &[u8]) -> Result<SigningKey512, JsError> {
    if signing_key.len() != SIGNING_KEY_SIZE {
        return Err(JsError::new(&format!(
            "the signing key must be {SIGNING_KEY_SIZE} bytes, got {}; keys from the old page version cannot be used",
            signing_key.len()
        )));
    }
    SigningKey512::decode(signing_key).ok_or_else(|| JsError::new("the signing key does not decode"))
}

fn check_len(name: &str, bytes: &[u8], expected: usize) -> Result<(), JsError> {
    if bytes.len() != expected {
        return Err(JsError::new(&format!("the {name} must be {expected} bytes, got {}", bytes.len())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_falcon512_verify_operands() {
        assert_eq!(SIGNATURE_SIZE, 666);
        assert_eq!(PUBLIC_KEY_SIZE, 897);
        assert_eq!(SIGNING_KEY_SIZE, 1313);
    }

    #[test]
    fn sign_verify_and_tamper() {
        let kp = generate_keypair();
        let message = [7u8; MESSAGE_SIZE];
        let context = [9u8; CONTEXT_SIZE];
        let sig = sign(&kp.signing_key, &message, &context).unwrap();
        assert!(verify(&sig, &kp.public_key, &message, &context).unwrap());
        assert_eq!(public_key_from_signing_key(&kp.signing_key).unwrap(), kp.public_key);

        let flip = |bytes: &[u8], i: usize| {
            let mut b = bytes.to_vec();
            b[i] ^= 1;
            b
        };
        assert!(!verify(&flip(&sig, 100), &kp.public_key, &message, &context).unwrap());
        assert!(!verify(&sig, &kp.public_key, &flip(&message, 0), &context).unwrap());
        assert!(!verify(&sig, &kp.public_key, &message, &flip(&context, 0)).unwrap());
    }
}
