//! SLH-DSA signing and verification (FIPS 205), in two parameter sets:
//! SHAKE-128s for block seals and SHAKE-128f for identity keys.
//!
//! Hash-based backup signature scheme. Independent security assumption
//! from ML-DSA (lattice) — survives even if lattice problems fall.

use rand::RngCore;
use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, Shake128f, Shake128s, Signature, SigningKey, VerifyingKey};

use crate::approved_mode::require_approved;
use crate::errors::CryptoError;

pub const SIG_BYTES: usize = 7856;
pub const SIG_BYTES_128F: usize = 17088;
pub const PK_BYTES: usize = 32;
pub const SK_BYTES: usize = 64;
const SEED_BYTES: usize = 16;

#[derive(Debug, Clone)]
pub struct SlhDsaPublicKey(pub Vec<u8>);

impl SlhDsaPublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != PK_BYTES {
            return Err(CryptoError::InvalidKey(format!(
                "SLH-DSA pk must be {PK_BYTES} bytes, got {}",
                bytes.len()
            )));
        }
        Ok(Self(bytes.to_vec()))
    }
}

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SlhDsaPrivateKey(pub Vec<u8>);

impl SlhDsaPrivateKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SlhDsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SlhDsaPrivateKey([REDACTED; {} bytes])", self.0.len())
    }
}

#[derive(Debug, Clone)]
pub struct SlhDsaSignature(pub Vec<u8>);

impl SlhDsaSignature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub struct SlhDsaKeyPair {
    pub public_key: SlhDsaPublicKey,
    pub private_key: SlhDsaPrivateKey,
}

pub fn generate_keypair() -> Result<SlhDsaKeyPair, CryptoError> {
    require_approved()?;
    Ok(generate_keypair_raw())
}

pub fn generate_keypair_raw() -> SlhDsaKeyPair {
    random_keypair::<Shake128s>()
}

pub fn generate_keypair_128f_raw() -> SlhDsaKeyPair {
    random_keypair::<Shake128f>()
}

fn random_keypair<P: ParameterSet>() -> SlhDsaKeyPair {
    let mut seeds = [0u8; 3 * SEED_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut seeds);
    let keypair = keypair_from_seeds::<P>(
        &seeds[..SEED_BYTES],
        &seeds[SEED_BYTES..2 * SEED_BYTES],
        &seeds[2 * SEED_BYTES..],
    );
    zeroize::Zeroize::zeroize(&mut seeds);
    keypair
}

fn keypair_from_seeds<P: ParameterSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> SlhDsaKeyPair {
    let signing_key = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    SlhDsaKeyPair {
        public_key: SlhDsaPublicKey(signing_key.verifying_key().to_vec()),
        private_key: SlhDsaPrivateKey(signing_key.to_vec()),
    }
}

pub fn sign_message(
    private_key: &SlhDsaPrivateKey,
    message: &[u8],
) -> Result<SlhDsaSignature, CryptoError> {
    require_approved()?;
    sign_message_raw(private_key, message)
}

pub fn sign_message_raw(
    private_key: &SlhDsaPrivateKey,
    message: &[u8],
) -> Result<SlhDsaSignature, CryptoError> {
    sign_randomized::<Shake128s>(private_key, message)
}

pub fn sign_message_128f_raw(
    private_key: &SlhDsaPrivateKey,
    message: &[u8],
) -> Result<SlhDsaSignature, CryptoError> {
    sign_randomized::<Shake128f>(private_key, message)
}

fn sign_randomized<P: ParameterSet>(
    private_key: &SlhDsaPrivateKey,
    message: &[u8],
) -> Result<SlhDsaSignature, CryptoError> {
    let mut additional_randomness = [0u8; SEED_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut additional_randomness);
    sign_with_context::<P>(private_key, message, &[], Some(&additional_randomness))
}

fn sign_with_context<P: ParameterSet>(
    private_key: &SlhDsaPrivateKey,
    message: &[u8],
    context: &[u8],
    additional_randomness: Option<&[u8]>,
) -> Result<SlhDsaSignature, CryptoError> {
    let signing_key = SigningKey::<P>::try_from(private_key.0.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid SLH-DSA secret key".into()))?;
    let signature = signing_key
        .try_sign_with_context(message, context, additional_randomness)
        .map_err(|_| CryptoError::InvalidKey("SLH-DSA context longer than 255 bytes".into()))?;
    Ok(SlhDsaSignature(signature.to_vec()))
}

pub fn verify_signature(
    public_key: &SlhDsaPublicKey,
    message: &[u8],
    signature: &SlhDsaSignature,
) -> Result<(), CryptoError> {
    require_approved()?;
    verify_signature_raw(public_key, message, signature)
}

pub fn verify_signature_raw(
    public_key: &SlhDsaPublicKey,
    message: &[u8],
    signature: &SlhDsaSignature,
) -> Result<(), CryptoError> {
    verify_with_context::<Shake128s>(public_key, message, &[], signature)
}

pub fn verify_signature_128f_raw(
    public_key: &SlhDsaPublicKey,
    message: &[u8],
    signature: &SlhDsaSignature,
) -> Result<(), CryptoError> {
    verify_with_context::<Shake128f>(public_key, message, &[], signature)
}

fn verify_with_context<P: ParameterSet>(
    public_key: &SlhDsaPublicKey,
    message: &[u8],
    context: &[u8],
    signature: &SlhDsaSignature,
) -> Result<(), CryptoError> {
    let verifying_key = VerifyingKey::<P>::try_from(public_key.0.as_slice())
        .map_err(|_| CryptoError::InvalidKey("invalid SLH-DSA public key".into()))?;
    let signature = Signature::<P>::try_from(signature.0.as_slice())
        .map_err(|_| CryptoError::InvalidSignature)?;
    verifying_key
        .try_verify_with_context(message, context, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_produces_valid_sizes() {
        let kp = generate_keypair_raw();
        assert_eq!(kp.public_key.as_bytes().len(), PK_BYTES);
        assert_eq!(kp.private_key.as_bytes().len(), SK_BYTES);
    }

    #[test]
    fn sign_verify_roundtrip() {
        let kp = generate_keypair_raw();
        let sig = sign_message_raw(&kp.private_key, b"SLH-DSA test").unwrap();
        assert_eq!(sig.as_bytes().len(), SIG_BYTES);
        verify_signature_raw(&kp.public_key, b"SLH-DSA test", &sig).unwrap();
    }

    #[test]
    fn wrong_message_fails() {
        let kp = generate_keypair_raw();
        let sig = sign_message_raw(&kp.private_key, b"correct").unwrap();
        assert!(verify_signature_raw(&kp.public_key, b"wrong", &sig).is_err());
    }

    #[test]
    fn cross_keypair_rejected() {
        let kp_a = generate_keypair_raw();
        let kp_b = generate_keypair_raw();
        let sig = sign_message_raw(&kp_a.private_key, b"cross-key").unwrap();
        assert!(verify_signature_raw(&kp_b.public_key, b"cross-key", &sig).is_err());
    }

    #[test]
    fn shake128f_signs_its_own_size_and_never_verifies_as_128s() {
        let kp = generate_keypair_128f_raw();
        let sig = sign_message_128f_raw(&kp.private_key, b"identity").unwrap();
        assert_eq!(sig.as_bytes().len(), SIG_BYTES_128F);
        verify_signature_128f_raw(&kp.public_key, b"identity", &sig).unwrap();
        assert!(verify_signature_raw(&kp.public_key, b"identity", &sig).is_err());
        let seal = sign_message_raw(&generate_keypair_raw().private_key, b"identity").unwrap();
        assert!(verify_signature_128f_raw(&kp.public_key, b"identity", &seal).is_err());
    }

    #[test]
    fn private_key_debug_redacted() {
        let kp = generate_keypair_raw();
        let dbg = format!("{:?}", kp.private_key);
        assert!(dbg.contains("REDACTED"));
    }

    mod acvp {
        use super::super::*;

        fn vectors() -> serde_json::Value {
            serde_json::from_str(include_str!("../tests/data/acvp_slhdsa_shake128s.json")).unwrap()
        }

        fn bytes(case: &serde_json::Value, field: &str) -> Vec<u8> {
            hex::decode(case[field].as_str().unwrap()).unwrap()
        }

        #[test]
        fn keygen_matches_nist_vectors() {
            let vectors = vectors();
            let cases = vectors["keyGen"].as_array().unwrap();
            assert_eq!(cases.len(), 10);
            for case in cases {
                let keypair = keypair_from_seeds::<Shake128s>(
                    &bytes(case, "skSeed"),
                    &bytes(case, "skPrf"),
                    &bytes(case, "pkSeed"),
                );
                assert_eq!(
                    keypair.public_key.as_bytes(),
                    bytes(case, "pk"),
                    "tcId {}",
                    case["tcId"]
                );
                assert_eq!(
                    keypair.private_key.as_bytes(),
                    bytes(case, "sk"),
                    "tcId {}",
                    case["tcId"]
                );
            }
        }

        #[test]
        fn siggen_matches_nist_vectors() {
            let vectors = vectors();
            let cases = vectors["sigGen"].as_array().unwrap();
            assert_eq!(cases.len(), 14);
            for case in cases {
                let additional_randomness = case["additionalRandomness"]
                    .as_str()
                    .map(|value| hex::decode(value).unwrap());
                let signature = sign_with_context::<Shake128s>(
                    &SlhDsaPrivateKey(bytes(case, "sk")),
                    &bytes(case, "message"),
                    &bytes(case, "context"),
                    additional_randomness.as_deref(),
                )
                .unwrap();
                assert_eq!(
                    signature.as_bytes(),
                    bytes(case, "signature"),
                    "tcId {}",
                    case["tcId"]
                );
            }
        }

        #[test]
        fn sigver_matches_nist_vectors() {
            let vectors = vectors();
            let cases = vectors["sigVer"].as_array().unwrap();
            assert_eq!(cases.len(), 14);
            for case in cases {
                let verified = verify_with_context::<Shake128s>(
                    &SlhDsaPublicKey(bytes(case, "pk")),
                    &bytes(case, "message"),
                    &bytes(case, "context"),
                    &SlhDsaSignature(bytes(case, "signature")),
                )
                .is_ok();
                assert_eq!(
                    verified,
                    case["testPassed"].as_bool().unwrap(),
                    "tcId {} ({})",
                    case["tcId"],
                    case["reason"]
                );
            }
        }
    }
}
