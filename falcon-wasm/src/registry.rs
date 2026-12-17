//! A registry of Falcon-512 public keys in a Merkle tree, hashed exactly as snarkVM's test program
//! `falcon512_verify_member.aleo` does (snarkVM-wasbad `synthesizer/src/vm/tests/test_v25/falcon512_verify.rs`):
//!
//! - The leaf of a public key is `hash.psd8.raw` of its 897 bytes, as a `[u8; 897]`.
//! - A parent node is `hash.psd4.raw` of `[left, right]`, as a `[field; 2]`.
//! - The tree has depth 10 (1,024 leaves). Unused leaves are zero.
//! - Leaf 0 holds the registry's tag, `hash.psd2.raw` of its name's bytes, so that two registries never share a root.
//!
//! All hashes use the same Poseidon instances as Aleo's `hash.psd2/psd4/psd8` instructions (domains
//! `AleoPoseidon2/4/8`), over the instructions' raw bit encoding.

use std::sync::OnceLock;

use fn_dsa_comm::poseidon::{Field, RawPreimage};
use snarkvm_console_algorithms::{Hash, Poseidon2, Poseidon4};
use snarkvm_console_types::environment::Console;
use snarkvm_console_types::prelude::Zero;

/// The depth of the tree, as `FALCON512_KEY_TREE_DEPTH` in the snarkVM test.
pub const TREE_DEPTH: usize = 10;
/// The number of leaves, including the tag in leaf 0.
pub const TREE_LEAVES: usize = 1 << TREE_DEPTH;

static POSEIDON2: OnceLock<Poseidon2<Console>> = OnceLock::new();
static POSEIDON4: OnceLock<Poseidon4<Console>> = OnceLock::new();

fn poseidon2() -> &'static Poseidon2<Console> {
    // The domain is a constant that sets up on every network.
    POSEIDON2.get_or_init(|| Poseidon2::setup("AleoPoseidon2").expect("Failed to setup Poseidon2"))
}

fn poseidon4() -> &'static Poseidon4<Console> {
    // The domain is a constant that sets up on every network.
    POSEIDON4.get_or_init(|| Poseidon4::setup("AleoPoseidon4").expect("Failed to setup Poseidon4"))
}

/// Returns the leaf of a public key: `hash.psd8.raw` of its bytes.
pub fn key_leaf(public_key: &[u8]) -> Field {
    let mut preimage = RawPreimage::new();
    preimage.push_bytes(public_key);
    preimage.hash()
}

/// Returns the tag of a registry, which fills leaf 0: `hash.psd2.raw` of its name's bytes.
pub fn registry_tag(name: &[u8]) -> Field {
    let mut preimage = RawPreimage::new();
    preimage.push_bytes(name);
    // Poseidon hashes any number of field elements.
    poseidon2().hash(&preimage.to_fields()).expect("Poseidon2 hashing cannot fail")
}

/// Returns the parent of two nodes: `hash.psd4.raw` of `[left, right]`.
pub fn parent(left: &Field, right: &Field) -> Field {
    let mut preimage = RawPreimage::new();
    preimage.push_field(left);
    preimage.push_field(right);
    // Poseidon hashes any number of field elements.
    poseidon4().hash(&preimage.to_fields()).expect("Poseidon4 hashing cannot fail")
}

/// Returns the levels of the tree with `leaves`, padded with zeros, from the leaves up to the root.
pub fn levels(leaves: &[Field]) -> Result<Vec<Vec<Field>>, String> {
    if leaves.len() > TREE_LEAVES {
        return Err(format!("a registry holds at most {TREE_LEAVES} leaves, got {}", leaves.len()));
    }
    let mut level = Vec::with_capacity(TREE_LEAVES);
    level.extend_from_slice(leaves);
    level.resize(TREE_LEAVES, Field::zero());
    let mut levels = Vec::with_capacity(TREE_DEPTH + 1);
    levels.push(level);
    for depth in 0..TREE_DEPTH {
        let parents = levels[depth].chunks(2).map(|pair| parent(&pair[0], &pair[1])).collect();
        levels.push(parents);
    }
    Ok(levels)
}

/// Returns the root of the tree with `leaves`.
pub fn root(leaves: &[Field]) -> Result<Field, String> {
    Ok(levels(leaves)?[TREE_DEPTH][0])
}

/// Returns the Merkle path of the leaf at `index`: its siblings from the leaf up, and whether the node at each
/// level is a right child (the bits of `index` from the lowest up), as the program's `merkle_proof` struct.
pub fn proof(leaves: &[Field], index: usize) -> Result<(Vec<Field>, Vec<bool>), String> {
    if index >= leaves.len() {
        return Err(format!("leaf {index} is not in a registry of {} leaves", leaves.len()));
    }
    let levels = levels(leaves)?;
    let siblings = (0..TREE_DEPTH).map(|depth| levels[depth][(index >> depth) ^ 1]).collect();
    let bits = (0..TREE_DEPTH).map(|depth| (index >> depth) & 1 == 1).collect();
    Ok((siblings, bits))
}

/// Returns the root that a Merkle path leads to from `leaf`, as the program's `merkle_parent` closure computes it.
pub fn root_from_path(leaf: Field, siblings: &[Field], bits: &[bool]) -> Result<Field, String> {
    if siblings.len() != TREE_DEPTH || bits.len() != TREE_DEPTH {
        return Err(format!(
            "a Merkle path has {TREE_DEPTH} siblings and {TREE_DEPTH} bits, got {} and {}",
            siblings.len(),
            bits.len()
        ));
    }
    Ok(siblings.iter().zip(bits).fold(leaf, |node, (sibling, &is_right)| {
        if is_right { parent(sibling, &node) } else { parent(&node, sibling) }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarkvm_console_network::{MainnetV0, Network};
    use snarkvm_console_program::{Literal, Plaintext, ToFieldsRaw};
    use snarkvm_console_types::U8;
    use std::str::FromStr;

    type N = MainnetV0;
    type NetworkField = snarkvm_console_types::Field<N>;

    fn to_network(field: &Field) -> NetworkField {
        NetworkField::from_str(&field.to_string()).unwrap()
    }

    fn byte_array(bytes: &[u8]) -> Plaintext<N> {
        Plaintext::Array(bytes.iter().map(|&b| Plaintext::from(Literal::U8(U8::new(b)))).collect(), Default::default())
    }

    fn bytes(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed)).collect()
    }

    // The snarkVM test's `falcon512_key_tree`, with the network's own hashes.
    fn reference_root(leaves: &[Field]) -> NetworkField {
        let mut level: Vec<NetworkField> = leaves.iter().map(to_network).collect();
        level.resize(TREE_LEAVES, NetworkField::zero());
        for _ in 0..TREE_DEPTH {
            level = level
                .chunks(2)
                .map(|children| {
                    let children = Plaintext::Array(
                        children.iter().map(|child| Plaintext::from(Literal::Field(*child))).collect(),
                        Default::default(),
                    );
                    N::hash_psd4(&children.to_fields_raw().unwrap()).unwrap()
                })
                .collect();
        }
        level[0]
    }

    #[test]
    fn key_leaf_is_hash_psd8_raw_of_the_key_bytes() {
        for seed in [0u8, 1, 200] {
            let public_key = bytes(897, seed);
            let expected = N::hash_psd8(&byte_array(&public_key).to_fields_raw().unwrap()).unwrap();
            assert_eq!(to_network(&key_leaf(&public_key)), expected);
        }
    }

    #[test]
    fn registry_tag_is_hash_psd2_raw_of_the_name_bytes() {
        for name in ["United Airlines customer service", "US Board Certified Oncologists", "x", "Zoë Ångström"] {
            let expected = N::hash_psd2(&byte_array(name.as_bytes()).to_fields_raw().unwrap()).unwrap();
            assert_eq!(to_network(&registry_tag(name.as_bytes())), expected, "{name}");
        }
    }

    #[test]
    fn parent_is_hash_psd4_raw_of_the_pair() {
        let (left, right) = (key_leaf(&bytes(897, 3)), registry_tag(b"registry"));
        let pair = Plaintext::Array(
            vec![Plaintext::from(Literal::Field(to_network(&left))), Plaintext::from(Literal::Field(to_network(&right)))],
            Default::default(),
        );
        assert_eq!(to_network(&parent(&left, &right)), N::hash_psd4(&pair.to_fields_raw().unwrap()).unwrap());
        assert_ne!(parent(&left, &right), parent(&right, &left));
    }

    #[test]
    fn root_matches_the_snarkvm_test_tree() {
        let mut leaves = vec![registry_tag(b"US Board Certified Oncologists")];
        for member in 0..3u8 {
            leaves.push(key_leaf(&bytes(897, member)));
            assert_eq!(to_network(&root(&leaves).unwrap()), reference_root(&leaves));
        }
    }

    #[test]
    fn proofs_lead_to_the_root_only_from_their_own_leaf() {
        let mut leaves = vec![Field::zero(); TREE_LEAVES];
        for index in [0usize, 5, 717, 1023] {
            leaves[index] = key_leaf(&bytes(897, index as u8));
        }
        let root = root(&leaves).unwrap();
        for index in [0usize, 5, 717, 1023] {
            let (siblings, bits) = proof(&leaves, index).unwrap();
            assert_eq!(bits, (0..TREE_DEPTH).map(|d| (index >> d) & 1 == 1).collect::<Vec<_>>());
            assert_eq!(root_from_path(leaves[index], &siblings, &bits).unwrap(), root);
            let other = if index == 5 { 717 } else { 5 };
            assert_ne!(root_from_path(leaves[other], &siblings, &bits).unwrap(), root);
            let mut flipped = bits.clone();
            flipped[0] = !flipped[0];
            assert_ne!(root_from_path(leaves[index], &siblings, &flipped).unwrap(), root);
        }
        assert!(proof(&leaves[..3], 3).is_err());
        assert!(levels(&vec![Field::zero(); TREE_LEAVES + 1]).is_err());
    }

    #[test]
    fn registries_with_the_same_keys_have_different_roots() {
        let keys: Vec<Field> = (0..3u8).map(|member| key_leaf(&bytes(897, member))).collect();
        let roots: Vec<Field> = ["Oncologists", "Ophthalmologists"]
            .iter()
            .flat_map(|name| {
                let mut leaves = vec![registry_tag(name.as_bytes())];
                let mut roots = vec![root(&leaves).unwrap()];
                for key in &keys {
                    leaves.push(*key);
                    roots.push(root(&leaves).unwrap());
                }
                roots
            })
            .collect();
        let unique: std::collections::HashSet<String> = roots.iter().map(|r| r.to_string()).collect();
        assert_eq!(unique.len(), roots.len());
    }
}
