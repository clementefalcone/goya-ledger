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

    pub fn sign(&self, message: &str) -> String {
        hex::encode(self.key.sign(message.as_bytes()).to_bytes())
    }
}
