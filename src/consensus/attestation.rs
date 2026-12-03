use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::identity::signing::{SigningProvider, SlhDsaSigningProvider};
use crate::mining::block_hash_with;
use crate::storage::errors::StorageError;
use crate::storage::traits::{Block, BlockAttestation};
use crate::storage::BlockStore;

const PUBLIC_KEY_BYTES: usize = pqc_crypto_module::slhdsa::PK_BYTES;
const MAX_AWAITING_PER_ATTESTER: usize = 256;

pub struct BlockAttestor {
    pub validator_id: String,
    pub signer: SlhDsaSigningProvider,
    pub attester_keys: HashMap<String, String>,
    pub store: Arc<dyn BlockStore>,
    pub awaiting_blocks: Mutex<BTreeSet<BlockAttestation>>,
}

impl BlockAttestor {
    pub fn attest(&self, block: &Block) -> Result<BlockAttestation, String> {
        let signature = self
            .signer
            .sign(&block_hash_with(block.hash_algorithm, block))
            .map_err(|e| format!("SLH-DSA attestation of block {} failed: {e}", block.height))?;
        let attestation = BlockAttestation {
            height: block.height,
            validator_id: self.validator_id.clone(),
            signature,
        };
        self.store
            .write_block_attestation(&attestation)
            .map_err(|e| format!("storing own attestation of block {}: {e}", block.height))?;
        self.accept_awaiting_blocks();
        Ok(attestation)
    }

    pub fn accept(&self, attestation: &BlockAttestation) -> Result<(), String> {
        let public_key = self
            .attester_keys
            .get(&attestation.validator_id)
            .ok_or_else(|| format!("{} is not a registered attester", attestation.validator_id))?;
        let block = match self.store.read_block(attestation.height) {
            Ok(block) => block,
            Err(StorageError::KeyNotFound(_)) => {
                self.await_block(attestation.clone());
                return Ok(());
            }
            Err(e) => {
                return Err(format!(
                    "attestation from {} for block {}: reading block failed ({e})",
                    attestation.validator_id, attestation.height
                ))
            }
        };
        if !crate::signature::verify::verify_slhdsa128s(
            public_key,
            &block_hash_with(block.hash_algorithm, &block),
            &hex::encode(&attestation.signature),
        ) {
            return Err(format!(
                "attestation from {} for block {}: SLH-DSA signature does not verify",
                attestation.validator_id, attestation.height
            ));
        }
        self.store
            .write_block_attestation(attestation)
            .map_err(|e| format!("storing attestation of block {}: {e}", attestation.height))
    }

    fn await_block(&self, attestation: BlockAttestation) {
        let mut awaiting = self
            .awaiting_blocks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let attester = attestation.validator_id.clone();
        awaiting.insert(attestation);
        let is_over_quota = awaiting
            .iter()
            .filter(|a| a.validator_id == attester)
            .count()
            > MAX_AWAITING_PER_ATTESTER;
        if let Some(highest) = awaiting
            .iter()
            .rev()
            .find(|a| is_over_quota && a.validator_id == attester)
            .cloned()
        {
            awaiting.remove(&highest);
        }
    }

    pub fn accept_awaiting_blocks(&self) {
        let awaiting = std::mem::take(
            &mut *self
                .awaiting_blocks
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        for attestation in awaiting {
            if let Err(reason) = self.accept(&attestation) {
                log::warn!("BFT: attestation dropped: {reason}");
            }
        }
    }
}

pub fn attester_keys_from_env_str(entries: &str) -> Result<HashMap<String, String>, String> {
    let mut keys = HashMap::new();
    for entry in entries.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (id, public_key_hex) = entry
            .split_once(':')
            .ok_or_else(|| format!("expected 'id:hex_pk', got '{entry}'"))?;
        let is_public_key =
            hex::decode(public_key_hex.trim()).is_ok_and(|bytes| bytes.len() == PUBLIC_KEY_BYTES);
        if !is_public_key {
            return Err(format!(
                "attester {id}: expected {PUBLIC_KEY_BYTES}-byte SLH-DSA public key in hex"
            ));
        }
        if keys
            .insert(id.trim().to_string(), public_key_hex.trim().to_lowercase())
            .is_some()
        {
            return Err(format!("duplicate attester {id}"));
        }
    }
    Ok(keys)
}

pub fn load_or_create_attestation_key(path: &Path) -> Result<SlhDsaSigningProvider, String> {
    if path.exists() {
        let data = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
        if data.len() <= PUBLIC_KEY_BYTES {
            return Err(format!(
                "{} holds {} bytes, too short for an SLH-DSA key",
                path.display(),
                data.len()
            ));
        }
        let (public_key, secret_key) = data.split_at(PUBLIC_KEY_BYTES);
        return SlhDsaSigningProvider::from_bytes(secret_key, public_key)
            .map_err(|e| format!("loading {}: {e}", path.display()));
    }
    let signer = SlhDsaSigningProvider::generate();
    let mut contents = signer.public_key_bytes().to_vec();
    contents.extend_from_slice(signer.private_key_bytes());
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| file.write_all(&contents))
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    zeroize::Zeroize::zeroize(&mut contents);
    Ok(signer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStore;

    fn store_with_blocks(heights: &[u64]) -> Arc<MemoryStore> {
        let store = Arc::new(MemoryStore::new());
        for &height in heights {
            store
                .write_block(&Block {
                    height,
                    timestamp: 1000 + height,
                    parent_hash: [0u8; 32],
                    merkle_root: [height as u8; 32],
                    transactions: vec![],
                    proposer: "proposer".into(),
                    signature: vec![],
                    signature_algorithm: Default::default(),
                    endorsements: vec![],
                    secondary_signature: None,
                    secondary_signature_algorithm: None,
                    hash_algorithm: Default::default(),
                    orderer_signature: None,
                    commit_qc: None,
                    transaction_data: vec![],
                })
                .unwrap();
        }
        store
    }

    fn attestor(id: &str, store: Arc<MemoryStore>) -> BlockAttestor {
        BlockAttestor {
            validator_id: id.to_string(),
            signer: SlhDsaSigningProvider::generate(),
            attester_keys: HashMap::new(),
            store,
            awaiting_blocks: Default::default(),
        }
    }

    #[test]
    fn peer_attestation_is_kept_only_when_registered_and_valid() {
        let peer = attestor("v1", store_with_blocks(&[7]));
        let local_store = store_with_blocks(&[7, 8]);
        let mut local = attestor("v0", local_store.clone());
        local.attester_keys =
            HashMap::from([("v1".to_string(), hex::encode(peer.signer.public_key()))]);
        let attestation = peer.attest(&peer.store.read_block(7).unwrap()).unwrap();

        let mut tampered = attestation.clone();
        tampered.signature[0] ^= 1;
        let mut unregistered = attestation.clone();
        unregistered.validator_id = "v9".into();
        let mut other_block = attestation.clone();
        other_block.height = 8;

        for rejected in [&tampered, &unregistered, &other_block] {
            assert!(local.accept(rejected).is_err());
        }
        assert!(local_store.block_attestations(7).unwrap().is_empty());
        assert!(local_store.block_attestations(8).unwrap().is_empty());
        local.accept(&attestation).unwrap();
        assert_eq!(
            local_store.block_attestations(7).unwrap(),
            vec![attestation]
        );
    }

    #[test]
    fn attestation_ahead_of_its_block_is_kept_until_the_block_commits() {
        let peer = attestor("v1", store_with_blocks(&[9]));
        let local_store = store_with_blocks(&[]);
        let mut local = attestor("v0", local_store.clone());
        local.attester_keys =
            HashMap::from([("v1".to_string(), hex::encode(peer.signer.public_key()))]);
        let block = peer.store.read_block(9).unwrap();
        let early = peer.attest(&block).unwrap();

        let mut forged = early.clone();
        forged.signature[0] ^= 1;
        local.accept(&forged).unwrap();
        local.accept(&early).unwrap();
        assert!(local_store.block_attestations(9).unwrap().is_empty());
        local_store.write_block(&block).unwrap();
        let own = local.attest(&block).unwrap();

        let stored: Vec<String> = local_store
            .block_attestations(9)
            .unwrap()
            .into_iter()
            .map(|a| a.validator_id)
            .collect();
        assert_eq!(stored, vec!["v0".to_string(), "v1".to_string()]);
        assert_eq!(own.validator_id, "v0");
    }

    #[test]
    fn attester_over_its_quota_leaves_the_others_waiting() {
        let flooder = attestor("v1", store_with_blocks(&[9]));
        let honest = attestor("v2", store_with_blocks(&[9]));
        let local_store = store_with_blocks(&[]);
        let mut local = attestor("v0", local_store.clone());
        local.attester_keys = HashMap::from([
            ("v1".to_string(), hex::encode(flooder.signer.public_key())),
            ("v2".to_string(), hex::encode(honest.signer.public_key())),
        ]);
        let block = honest.store.read_block(9).unwrap();
        let kept = honest.attest(&block).unwrap();
        local.accept(&kept).unwrap();

        let flood = BlockAttestation {
            height: 0,
            validator_id: "v1".into(),
            signature: vec![0; 8],
        };
        let quota = MAX_AWAITING_PER_ATTESTER as u64;
        for height in 100..100 + quota + 5 {
            local
                .accept(&BlockAttestation {
                    height,
                    ..flood.clone()
                })
                .unwrap();
        }

        let awaiting = local.awaiting_blocks.lock().unwrap().clone();
        let flooded: Vec<u64> = awaiting
            .iter()
            .filter(|a| a.validator_id == "v1")
            .map(|a| a.height)
            .collect();
        assert_eq!(flooded, (100..100 + quota).collect::<Vec<_>>());
        assert!(awaiting.contains(&kept));
        local_store.write_block(&block).unwrap();
        local.attest(&block).unwrap();
        assert!(local_store.block_attestations(9).unwrap().contains(&kept));
    }

    #[test]
    fn attester_keys_reject_malformed_entries() {
        let key = "ab".repeat(PUBLIC_KEY_BYTES);
        assert_eq!(
            attester_keys_from_env_str(&format!("v0:{key}, v1:{}", key.to_uppercase()))
                .unwrap()
                .len(),
            2
        );
        assert!(attester_keys_from_env_str(&format!("v0:{key},v0:{key}")).is_err());
        assert!(attester_keys_from_env_str("v0:abcd").is_err());
        assert!(attester_keys_from_env_str(&key).is_err());
    }

    #[test]
    fn attestation_key_survives_restart() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("attestation_key_slhdsa128s.bin");
        let created = load_or_create_attestation_key(&path).unwrap();
        let loaded = load_or_create_attestation_key(&path).unwrap();
        assert_eq!(created.public_key(), loaded.public_key());
        let signature = loaded.sign(b"restart").unwrap();
        assert!(created.verify(b"restart", &signature).unwrap());
    }
}
