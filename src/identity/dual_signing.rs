//! Dual-signing support for crypto-agility migration.
//!
//! During a PQC transition, blocks and endorsements can carry both a classical
//! and a post-quantum signature. This module provides helpers to:
//!
//! - Sign data with two providers simultaneously
//! - Verify that both signatures are valid

use crate::identity::signing::{SigningAlgorithm, SigningError, SigningProvider};

/// Result of signing data with two providers.
pub struct DualSignature {
    pub primary_signature: Vec<u8>,
    pub primary_algorithm: SigningAlgorithm,
    pub secondary_signature: Vec<u8>,
    pub secondary_algorithm: SigningAlgorithm,
}

/// Sign `data` with both a primary and secondary provider.
pub fn dual_sign(
    data: &[u8],
    primary: &dyn SigningProvider,
    secondary: &dyn SigningProvider,
) -> Result<DualSignature, SigningError> {
    Ok(DualSignature {
        primary_signature: primary.sign(data)?,
        primary_algorithm: primary.algorithm(),
        secondary_signature: secondary.sign(data)?,
        secondary_algorithm: secondary.algorithm(),
    })
}

pub fn verify_dual<F1, F2>(primary_verify: F1, secondary_verify: F2) -> Result<bool, SigningError>
where
    F1: FnOnce() -> Result<bool, SigningError>,
    F2: FnOnce() -> Result<bool, SigningError>,
{
    Ok(primary_verify()? && secondary_verify()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::signing::{MlDsaSigningProvider, SoftwareSigningProvider};

    #[test]
    fn dual_sign_produces_two_signatures() {
        let ed = SoftwareSigningProvider::generate();
        let pqc = MlDsaSigningProvider::generate();
        let result = dual_sign(b"hello", &ed, &pqc).unwrap();
        assert_eq!(result.primary_algorithm, SigningAlgorithm::Ed25519);
        assert_eq!(result.secondary_algorithm, SigningAlgorithm::MlDsa65);
        assert_eq!(result.primary_signature.len(), 64);
        assert_eq!(result.secondary_signature.len(), 3309);
    }

    #[test]
    fn verify_dual_rejects_unless_both_signatures_verify() {
        assert!(!verify_dual(|| Ok(true), || Ok(false)).unwrap());
        assert!(!verify_dual(|| Ok(false), || Ok(true)).unwrap());
        assert!(verify_dual(|| Ok(true), || Ok(true)).unwrap());
    }

    #[test]
    fn dual_sign_and_verify_roundtrip() {
        let ed = SoftwareSigningProvider::generate();
        let pqc = MlDsaSigningProvider::generate();
        let data = b"migration test";
        let ds = dual_sign(data, &ed, &pqc).unwrap();

        let ok = verify_dual(
            || ed.verify(data, &ds.primary_signature),
            || pqc.verify(data, &ds.secondary_signature),
        )
        .unwrap();
        assert!(ok);
    }
}
