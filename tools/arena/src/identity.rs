use ml_dsa::{Keypair, MlDsa65, SignatureEncoding, Signer, SigningKey, B32};
use sha3::{Digest, Sha3_512};

pub struct Identity {
    key: SigningKey<MlDsa65>,
    pub public_key: String,
    pub did: String,
}

impl Identity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let key = SigningKey::<MlDsa65>::from_seed(&B32::from(seed));
        let public_key_bytes = key.verifying_key().encode();
        Self {
            public_key: hex::encode(public_key_bytes),
            did: format!(
                "did:goya:{}",
                hex::encode(Sha3_512::digest(public_key_bytes))
            ),
            key,
        }
    }

    pub fn from_hex_seed(seed: &str) -> Result<Self, String> {
        let bytes: [u8; 32] = hex::decode(seed)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| format!("identity seed {seed:?} is not 32 bytes of hex"))?;
        Ok(Self::from_seed(bytes))
    }

    pub fn sign(&self, message: &str) -> String {
        hex::encode(self.key.sign(message.as_bytes()).to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::Identity;

    #[test]
    fn hex_seed_gives_the_same_identity_as_raw_seed_and_rejects_bad_input() {
        let seed = [7u8; 32];
        assert_eq!(
            Identity::from_hex_seed(&hex::encode(seed)).unwrap().did,
            Identity::from_seed(seed).did
        );
        assert!(Identity::from_hex_seed("abcd").is_err());
        assert!(Identity::from_hex_seed(&"zz".repeat(32)).is_err());
    }
}
