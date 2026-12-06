//! Mining service backed by BlockStore.
//!
//! Encapsulates block creation, reward calculation, and persistence
//! using the new storage layer. Replaces `Blockchain::mine_block_with_reward`.

use crate::crypto::hasher::{hash_with, HashAlgorithm};
use crate::identity::signing::{SigningAlgorithm, SigningProvider};
use crate::ordering::block_hash_for_signing;
use crate::storage::traits::{Block, BlockStore, Transaction};
use crate::tokenomics::economics::EconomicsState;
use crate::transaction::mempool::TransactionPool;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BLOCK_REWARD_ACCOUNT: &str = "block-rewards";
pub const MAX_BLOCK_TRANSACTIONS: usize = 200;

/// Configuration for the mining service.
#[derive(Debug, Clone)]
pub struct MiningConfig {
    pub base_reward: u64,
    pub halving_interval: u64,
    pub burn_percentage: u64,
    pub miner_fee_share: u64,
}

impl Default for MiningConfig {
    fn default() -> Self {
        Self {
            base_reward: 50,
            halving_interval: 210_000,
            burn_percentage: 80,
            miner_fee_share: 20,
        }
    }
}

/// Mining service that creates blocks and writes them to BlockStore.
pub struct MiningService {
    store: Arc<dyn BlockStore>,
    config: MiningConfig,
    signer: Option<Arc<dyn SigningProvider>>,
    secondary_signer: Option<Arc<dyn SigningProvider>>,
    economics: Option<Arc<Mutex<EconomicsState>>>,
}

impl MiningService {
    pub fn new(store: Arc<dyn BlockStore>, config: MiningConfig) -> Self {
        Self {
            store,
            config,
            signer: None,
            secondary_signer: None,
            economics: None,
        }
    }

    pub fn with_economics(mut self, economics: Arc<Mutex<EconomicsState>>) -> Self {
        self.economics = Some(economics);
        self
    }

    /// Attach a signing provider for block signatures.
    pub fn with_signer(mut self, signer: Arc<dyn SigningProvider>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Attach a secondary signing provider for dual signatures (PQC migration).
    pub fn with_secondary_signer(mut self, signer: Arc<dyn SigningProvider>) -> Self {
        self.secondary_signer = Some(signer);
        self
    }

    /// Mine a new block with the given transactions and miner reward.
    ///
    /// Returns the block height on success.
    pub fn mine_block(
        &self,
        miner_address: &str,
        transactions: Vec<Transaction>,
    ) -> Result<u64, String> {
        let block = self.build_block(miner_address, transactions)?;
        persist_block(self.store.as_ref(), &block)?;
        Ok(block.height)
    }

    pub fn build_block(
        &self,
        miner_address: &str,
        transactions: Vec<Transaction>,
    ) -> Result<Block, String> {
        let latest_height = self.store.get_latest_height().unwrap_or(0);
        let new_height = if self.store.block_exists(0).unwrap_or(false) {
            latest_height + 1
        } else {
            0
        };

        let total_fees: u64 = transactions.iter().map(|tx| tx.fee).sum();
        let (reward, proposer_fees) = if let Some(ref econ) = self.economics {
            let mut state = econ.lock().unwrap_or_else(|e| e.into_inner());
            let (new_state, fee_split, reward) = crate::tokenomics::economics::process_block(
                &state,
                transactions.len() as u64,
                total_fees,
            );
            *state = new_state;
            (reward, fee_split.proposer)
        } else {
            (self.calculate_reward(new_height), 0)
        };
        let total_reward = reward + proposer_fees;

        // Build coinbase transaction
        let coinbase = Transaction {
            id: format!("coinbase-{new_height}"),
            block_height: new_height,
            timestamp: now(),
            input_did: "coinbase".to_string(),
            output_recipient: BLOCK_REWARD_ACCOUNT.to_string(),
            amount: total_reward,
            state: "confirmed".to_string(),
            fee: 0,
            payload: None,
        };

        let parent_hash = parent_hash_at(self.store.as_ref(), new_height)?;

        // Collect all tx IDs
        let mut all_tx_ids = vec![coinbase.id.clone()];
        all_tx_ids.extend(transactions.iter().map(|tx| tx.id.clone()));

        let mut all_tx_data = vec![coinbase.clone()];
        all_tx_data.extend(transactions.iter().cloned());

        let merkle_root = transactions_merkle_root(&all_tx_data);

        let mut block = Block {
            height: new_height,
            timestamp: now(),
            parent_hash,
            merkle_root,
            transactions: all_tx_ids,
            proposer: miner_address.to_string(),
            signature: Vec::new(),
            signature_algorithm: SigningAlgorithm::default(),
            endorsements: Vec::new(),
            secondary_signature: None,
            secondary_signature_algorithm: None,
            hash_algorithm: HashAlgorithm::default(),
            orderer_signature: None,
            commit_qc: None,
            transaction_data: all_tx_data,
        };

        let signing_hash = block_hash_for_signing(&block);

        if let Some(ref signer) = self.signer {
            if let Ok(sig) = signer.sign(&signing_hash) {
                block.signature = sig;
                block.signature_algorithm = signer.algorithm();
            }
        }

        if let Some(ref secondary) = self.secondary_signer {
            if let Ok(sig) = secondary.sign(&signing_hash) {
                block.secondary_signature = Some(sig);
                block.secondary_signature_algorithm = Some(secondary.algorithm());
            }
        }

        Ok(block)
    }

    /// Calculate mining reward with halving schedule.
    fn calculate_reward(&self, height: u64) -> u64 {
        let halvings = height / self.config.halving_interval;
        self.config.base_reward >> halvings.min(64)
    }
}

pub fn persist_block(store: &dyn BlockStore, block: &Block) -> Result<(), String> {
    store
        .write_block(block)
        .map_err(|e| format!("failed to write block {}: {e}", block.height))?;

    for tx in &block.transaction_data {
        let mut tx = tx.clone();
        tx.block_height = block.height;
        tx.state = "confirmed".to_string();
        if let Err(e) = crate::transaction::apply_tx_payload(store, &tx) {
            log::warn!("tx {} payload rejected: {e}", tx.id);
            tx.state = crate::transaction::value::INVALID_PAYLOAD.to_string();
        }
        store
            .write_transaction(&tx)
            .map_err(|e| format!("failed to write tx {}: {e}", tx.id))?;
    }

    crate::storage::chain_state::verify_state_checkpoint(
        store,
        block,
        &crate::storage::chain_state::MAINNET_STATE_CHECKPOINTS,
    )
}

/// Compute SHA-256 hash of a block (for parent_hash linkage).
pub fn block_hash(block: &Block) -> [u8; 32] {
    block_hash_with(crate::crypto::hasher::configured_algorithm(), block)
}

pub fn block_hash_with(algorithm: HashAlgorithm, block: &Block) -> [u8; 32] {
    let data = format!(
        "{}:{}:{:?}:{:?}:{:?}",
        block.height, block.timestamp, block.parent_hash, block.transactions, block.merkle_root
    );
    hash_with(algorithm, data.as_bytes())
}

pub fn parent_hash_at(store: &dyn BlockStore, height: u64) -> Result<[u8; 32], String> {
    let parent_height = match height.checked_sub(1) {
        Some(parent_height) => parent_height,
        None => return Ok([0u8; 32]),
    };
    let parent_exists = store
        .block_exists(parent_height)
        .map_err(|e| format!("failed to check parent block {parent_height}: {e}"))?;
    if !parent_exists {
        return Ok([0u8; 32]);
    }
    store
        .read_block(parent_height)
        .map(|parent| block_hash(&parent))
        .map_err(|e| format!("failed to read parent block {parent_height}: {e}"))
}

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;

pub fn transactions_merkle_root(transactions: &[Transaction]) -> [u8; 32] {
    merkle_levels(crate::crypto::hasher::configured_algorithm(), transactions)
        .last()
        .and_then(|root_level| root_level.first().copied())
        .unwrap_or([0u8; 32])
}

pub fn merkle_leaf(algorithm: HashAlgorithm, transaction: &Transaction) -> [u8; 32] {
    let encoded = serde_json::to_vec(transaction).expect("Transaction always serializes to JSON");
    hash_with(
        algorithm,
        &[&[MERKLE_LEAF_PREFIX], encoded.as_slice()].concat(),
    )
}

pub fn merkle_node(algorithm: HashAlgorithm, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_with(
        algorithm,
        &[&[MERKLE_NODE_PREFIX], left.as_slice(), right.as_slice()].concat(),
    )
}

pub fn merkle_levels(algorithm: HashAlgorithm, transactions: &[Transaction]) -> Vec<Vec<[u8; 32]>> {
    let mut levels: Vec<Vec<[u8; 32]>> = vec![transactions
        .iter()
        .map(|tx| merkle_leaf(algorithm, tx))
        .collect()];
    while levels[levels.len() - 1].len() > 1 {
        let next = levels[levels.len() - 1]
            .chunks(2)
            .map(|pair| merkle_node(algorithm, &pair[0], pair.get(1).unwrap_or(&pair[0])))
            .collect();
        levels.push(next);
    }
    levels
}

pub struct BlockProducer {
    pub pool: Arc<Mutex<TransactionPool>>,
    pub mining: Arc<MiningService>,
    pub wake: Arc<tokio::sync::Notify>,
}

pub async fn run_block_producer(
    producer: BlockProducer,
    interval: std::time::Duration,
    on_block: impl Fn(u64),
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = producer.wake.notified() => {}
        }
        while let Some(height) = produce_block(&producer) {
            on_block(height);
        }
    }
}

fn produce_block(producer: &BlockProducer) -> Option<u64> {
    let transactions = producer
        .pool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain_for_block(MAX_BLOCK_TRANSACTIONS);
    if transactions.is_empty() {
        return None;
    }
    let count = transactions.len();
    match producer.mining.mine_block("auto-miner", transactions) {
        Ok(height) => {
            log::info!("mined block {height} with {count} tx(s)");
            Some(height)
        }
        Err(e) => {
            log::error!("block with {count} tx(s) not mined: {e}");
            None
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStore;

    #[test]
    fn mine_genesis_block() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());

        let height = service.mine_block("miner1", vec![]).unwrap();
        assert_eq!(height, 0);

        let block = store.read_block(0).unwrap();
        assert_eq!(block.proposer, "miner1");
        assert_eq!(block.transactions.len(), 1); // coinbase only
    }

    #[test]
    fn build_block_leaves_store_untouched() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());
        service.mine_block("miner1", vec![]).unwrap();

        let block = service.build_block("miner1", vec![]).unwrap();

        assert_eq!(block.height, 1);
        assert_eq!(block.parent_hash, block_hash(&store.read_block(0).unwrap()));
        assert!(!store.block_exists(1).unwrap());
    }

    #[test]
    fn persisting_a_built_block_confirms_its_transactions() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());
        service.mine_block("miner1", vec![]).unwrap();
        let block = service
            .build_block("leader", vec![notarization_tx(&"b".repeat(64))])
            .unwrap();

        persist_block(store.as_ref(), &block).unwrap();

        let tx = store.read_transaction("notarize:abc").unwrap();
        assert_eq!(tx.state, "confirmed");
        assert_eq!(tx.block_height, 1);
        assert!(store.block_exists(1).unwrap());
    }

    #[test]
    fn block_reward_never_credits_the_proposer() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());

        service.mine_block("miner1", vec![]).unwrap();

        assert_eq!(store.calculate_balance("miner1").unwrap(), 0);
        assert!(store.calculate_balance(BLOCK_REWARD_ACCOUNT).unwrap() > 0);
    }

    #[test]
    fn mine_second_block_links_parent() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());

        service.mine_block("miner1", vec![]).unwrap();
        service.mine_block("miner1", vec![]).unwrap();

        let block1 = store.read_block(1).unwrap();
        let block0 = store.read_block(0).unwrap();
        assert_eq!(block1.parent_hash, block_hash(&block0));
    }

    fn notarization_tx(content_hash: &str) -> Transaction {
        Transaction {
            id: "notarize:abc".to_string(),
            block_height: 0,
            timestamp: 0,
            input_did: "did:goya:signer".to_string(),
            output_recipient: content_hash.to_string(),
            amount: 0,
            state: format!("{{\"content_hash\":\"{content_hash}\"}}"),
            fee: 0,
            payload: None,
        }
    }

    #[test]
    fn mined_block_merkle_root_commits_to_transaction_content() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());
        service
            .mine_block("miner1", vec![notarization_tx(&"a".repeat(64))])
            .unwrap();

        let block = store.read_block(0).unwrap();
        assert_eq!(
            block.merkle_root,
            transactions_merkle_root(&block.transaction_data)
        );

        let mut tampered = block.transaction_data.clone();
        tampered[1].state = format!("{{\"content_hash\":\"{}\"}}", "b".repeat(64));
        assert_ne!(block.merkle_root, transactions_merkle_root(&tampered));
    }

    #[test]
    fn block_hash_changes_when_merkle_root_changes() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());
        service.mine_block("miner1", vec![]).unwrap();
        let block = store.read_block(0).unwrap();

        let mut tampered = block.clone();
        tampered.merkle_root[0] ^= 0xff;
        assert_ne!(block_hash(&block), block_hash(&tampered));
    }

    #[test]
    fn merkle_root_depends_on_transaction_order() {
        let first = notarization_tx(&"a".repeat(64));
        let second = notarization_tx(&"b".repeat(64));
        assert_ne!(
            transactions_merkle_root(&[first.clone(), second.clone()]),
            transactions_merkle_root(&[second, first])
        );
    }

    #[test]
    fn mining_reward_halves() {
        let store = Arc::new(MemoryStore::new());
        let config = MiningConfig {
            halving_interval: 10,
            ..Default::default()
        };
        let service = MiningService::new(store, config);

        assert_eq!(service.calculate_reward(0), 50);
        assert_eq!(service.calculate_reward(9), 50);
        assert_eq!(service.calculate_reward(10), 25);
        assert_eq!(service.calculate_reward(20), 12);
    }

    #[test]
    fn mine_block_with_transactions() {
        let store = Arc::new(MemoryStore::new());
        let service = MiningService::new(store.clone(), MiningConfig::default());

        let tx = Transaction {
            id: "tx-1".to_string(),
            block_height: 0,
            timestamp: 0,
            input_did: "alice".to_string(),
            output_recipient: "bob".to_string(),
            amount: 10,
            state: "pending".to_string(),
            fee: 0,
            payload: None,
        };

        let height = service.mine_block("miner1", vec![tx]).unwrap();
        assert_eq!(height, 0);

        let block = store.read_block(0).unwrap();
        assert_eq!(block.transactions.len(), 2); // coinbase + tx-1

        // Verify transaction was persisted with confirmed state
        let stored_tx = store.read_transaction("tx-1").unwrap();
        assert_eq!(stored_tx.state, "confirmed");
        assert_eq!(stored_tx.block_height, 0);
    }

    #[test]
    fn mine_block_with_dual_signature() {
        use crate::identity::signing::{MlDsaSigningProvider, SoftwareSigningProvider};

        let store = Arc::new(MemoryStore::new());
        let primary: Arc<dyn SigningProvider> = Arc::new(SoftwareSigningProvider::generate());
        let secondary: Arc<dyn SigningProvider> = Arc::new(MlDsaSigningProvider::generate());

        let service = MiningService::new(store.clone(), MiningConfig::default())
            .with_signer(primary)
            .with_secondary_signer(secondary);

        service.mine_block("miner1", vec![]).unwrap();
        let block = store.read_block(0).unwrap();

        assert_eq!(block.signature_algorithm, SigningAlgorithm::Ed25519);
        assert_eq!(block.signature.len(), 64);
        assert_eq!(
            block.secondary_signature_algorithm,
            Some(SigningAlgorithm::MlDsa65)
        );
        assert_eq!(block.secondary_signature.as_ref().unwrap().len(), 3309);
    }

    #[tokio::test]
    async fn producer_mines_as_soon_as_woken() {
        let store = Arc::new(MemoryStore::new());
        let pool = Arc::new(Mutex::new(TransactionPool::new()));
        let wake = Arc::new(tokio::sync::Notify::new());
        tokio::spawn(run_block_producer(
            BlockProducer {
                pool: pool.clone(),
                mining: Arc::new(MiningService::new(store.clone(), MiningConfig::default())),
                wake: wake.clone(),
            },
            std::time::Duration::from_secs(3600),
            |_| {},
        ));

        pool.lock()
            .unwrap()
            .add(notarization_tx(&"a".repeat(64)))
            .unwrap();
        wake.notify_one();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !store.block_exists(0).unwrap() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("block mined well before the hour-long interval");
        assert_eq!(
            store.read_transaction("notarize:abc").unwrap().state,
            "confirmed"
        );
    }
}
