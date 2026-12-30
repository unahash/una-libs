// SPDX-License-Identifier: MPL-2.0
//! Zcash Equihash (200, 9) validation and the corresponding SHA-256d share hash.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};

pub const PREFIX_BYTES: usize = 108;
pub const NONCE_BYTES: usize = 32;
pub const HEADER_BYTES: usize = PREFIX_BYTES + NONCE_BYTES;
pub const SOLUTION_BYTES: usize = 1344;
pub const SOLUTION_LENGTH_PREFIX: [u8; 3] = [0xfd, 0x40, 0x05];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquihashFailure {
    DuplicateIndices,
    Collision,
    NonZeroRoot,
    Ordering,
    Other,
}

/// Validate a proof without formatting diagnostic errors on invalid input.
pub fn is_valid(header: &[u8; HEADER_BYTES], solution: &[u8; SOLUTION_BYTES]) -> bool {
    check_proof(header, solution).is_ok()
}

fn check_proof(
    header: &[u8; HEADER_BYTES],
    solution: &[u8; SOLUTION_BYTES],
) -> Result<(), equihash::Error> {
    let (prefix, nonce) = header.split_at(PREFIX_BYTES);
    equihash::is_valid_solution(200, 9, prefix, nonce, solution)
}

/// Validate the proof against the exact header and nonce used for mining.
pub fn verify(
    header: &[u8; HEADER_BYTES],
    solution: &[u8; SOLUTION_BYTES],
) -> Result<(), EquihashFailure> {
    check_proof(header, solution).map_err(|error| {
        // Upstream exposes only Display. The classification is diagnostic.
        match error.to_string().as_str() {
            "Invalid solution: duplicate indices" => EquihashFailure::DuplicateIndices,
            "Invalid solution: invalid collision length between StepRows" => {
                EquihashFailure::Collision
            }
            "Invalid solution: root hash of tree is non-zero" => EquihashFailure::NonZeroRoot,
            "Invalid solution: Index tree incorrectly ordered" => EquihashFailure::Ordering,
            _ => EquihashFailure::Other,
        }
    })
}

/// Return SHA-256d of the header, CompactSize proof length and packed proof bytes.
pub fn share_hash(header: &[u8; HEADER_BYTES], solution: &[u8; SOLUTION_BYTES]) -> [u8; 32] {
    let mut first = Sha256::new();
    first.update(header);
    first.update(SOLUTION_LENGTH_PREFIX);
    first.update(solution);
    Sha256::digest(first.finalize()).into()
}

/// Zcash interprets the raw digest as a little-endian uint256 and the supplied
/// target as a big-endian uint256. The comparison includes equality.
pub fn meets_target(digest: &[u8; 32], target: &[u8; 32]) -> bool {
    digest.iter().rev().cmp(target.iter()).is_le()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_is_inclusive_and_digest_uses_little_endian() {
        let mut digest = [0; 32];
        let mut target = [0; 32];
        digest[0] = 100;
        target[31] = 100;
        assert!(meets_target(&digest, &target));
        target[31] = 99;
        assert!(!meets_target(&digest, &target));
        target[31] = 101;
        assert!(meets_target(&digest, &target));
    }

    #[test]
    fn encoded_header_hash_matches_a_known_vector_and_zero_proof_is_rejected() {
        let header = [0; HEADER_BYTES];
        let proof = [0; SOLUTION_BYTES];
        assert_eq!(share_hash(&header, &proof), HASH_VECTOR);
        assert!(verify(&header, &proof).is_err());
        assert!(!is_valid(&header, &proof));
    }

    const HASH_VECTOR: [u8; 32] = [
        0x24, 0x11, 0x45, 0x54, 0x57, 0x5e, 0x31, 0x30, 0xfa, 0x81, 0x5f, 0xe3, 0x79, 0x02, 0x30,
        0x1c, 0xc6, 0xf9, 0xa6, 0x95, 0xb1, 0xb9, 0xa7, 0xcf, 0xad, 0x5e, 0xbd, 0x63, 0x03, 0x6b,
        0x6f, 0x1f,
    ];
}
