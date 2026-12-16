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
