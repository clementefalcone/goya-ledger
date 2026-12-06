use crate::identity::operations::IdentityOpError;
use crate::storage::errors::StorageResult;
use crate::storage::traits::{BlockStore, Transaction, TxPayload};

pub const MINT_ACCOUNT: &str = "0";
pub const INVALID_PAYLOAD: &str = "invalid_payload";
const TRANSFERS_COMMITTED_BEFORE_SIGNATURES_WERE_KEPT: &[&str] =
    &["b2d3ae7d-bc8b-4c06-be39-f2261c39b398"];

pub fn transfer_message(from: &str, to: &str, amount: u64, nonce: u64) -> String {
    format!("transfer:{from}:{to}:{amount}:{nonce}")
}

pub fn savings_lock_message(did: &str, amount: u64, unlock_at: u64, nonce: u64) -> String {
    format!("savings_lock:{did}:{amount}:{unlock_at}:{nonce}")
}

pub fn savings_release_message(did: &str, lock_id: &str, nonce: u64) -> String {
    format!("savings_release:{did}:{lock_id}:{nonce}")
}

pub fn vault_address(lock_id: &str) -> String {
    format!("savings:{lock_id}")
}

pub fn signer_of(account: &str) -> Result<String, IdentityOpError> {
    match account {
        MINT_ACCOUNT => std::env::var("NOTA_ISSUER_DID").map_err(|_| {
            IdentityOpError::Invalid(
                "minting from \"0\" is disabled: NOTA_ISSUER_DID is not configured".to_string(),
            )
        }),
        sender => Ok(sender.to_string()),
    }
}

pub fn committed_nonce(store: &dyn BlockStore, author: &str) -> u64 {
    store
        .transactions_for_address(author)
        .unwrap_or_default()
        .iter()
        .filter(|tx| tx.signed_author() == Some(author))
        .count() as u64
}

pub fn require_account_signature(
    store: &dyn BlockStore,
    did: &str,
    message: &str,
    signature: &str,
) -> Result<(), IdentityOpError> {
    let identity = store
        .read_identity(did)
        .map_err(|e| IdentityOpError::NotFound(format!("identity {did}: {e}")))?;
    if identity.status != "active" {
        return Err(IdentityOpError::Conflict(format!(
            "identity {did} is {}",
            identity.status
        )));
    }
    let algorithm = crate::signature::verify::infer_algorithm_from_key(&identity.public_key)
        .ok_or_else(|| {
            IdentityOpError::BadSignature(format!("identity {did} has no usable public key"))
        })?;
    crate::crypto::quarantine::require_not_quarantined(store, algorithm)?;
    if !crate::signature::verify_signature(
        algorithm,
        &identity.public_key,
        message.as_bytes(),
        signature,
    ) {
        return Err(IdentityOpError::BadSignature(format!(
            "{algorithm} signature over \"{message}\" does not verify for {did}"
        )));
    }
    Ok(())
}

fn invalid(tx: &Transaction, reason: String) -> IdentityOpError {
    IdentityOpError::Invalid(format!("transaction {}: {reason}", tx.id))
}

fn require_next_nonce(store: &dyn BlockStore, tx: &Transaction, nonce: u64) -> StorageResult<()> {
    let author = tx.signed_author().unwrap_or_default();
    let expected = committed_nonce(store, author);
    if nonce != expected {
        return Err(invalid(
            tx,
            format!("nonce {nonce} of {author}, expected {expected}"),
        )
        .into());
    }
    Ok(())
}

fn require_spendable(store: &dyn BlockStore, tx: &Transaction) -> StorageResult<()> {
    if tx.amount == 0 {
        return Err(invalid(tx, "moves no amount".to_string()).into());
    }
    if tx.input_did == MINT_ACCOUNT {
        return Ok(());
    }
    let balance = store.calculate_balance(&tx.input_did)?;
    if balance < tx.amount {
        return Err(invalid(
            tx,
            format!("{} holds {balance}, below {}", tx.input_did, tx.amount),
        )
        .into());
    }
    Ok(())
}

pub fn apply_signed_transfer(
    store: &dyn BlockStore,
    tx: &Transaction,
    nonce: u64,
    signature: &str,
) -> StorageResult<()> {
    if signature.is_empty()
        && TRANSFERS_COMMITTED_BEFORE_SIGNATURES_WERE_KEPT.contains(&tx.id.as_str())
    {
        return Ok(());
    }
    if tx.input_did == tx.output_recipient {
        return Err(invalid(
            tx,
            format!("sender and recipient are both {}", tx.input_did),
        )
        .into());
    }
    let message = transfer_message(&tx.input_did, &tx.output_recipient, tx.amount, nonce);
    require_account_signature(store, &signer_of(&tx.input_did)?, &message, signature)?;
    require_next_nonce(store, tx, nonce)?;
    require_spendable(store, tx)
}

pub fn apply_savings_lock(
    store: &dyn BlockStore,
    tx: &Transaction,
    unlock_at: u64,
    nonce: u64,
    signature: &str,
) -> StorageResult<()> {
    if tx.output_recipient != vault_address(&tx.id) {
        return Err(invalid(
            tx,
            format!(
                "a lock pays {}, not {}",
                vault_address(&tx.id),
                tx.output_recipient
            ),
        )
        .into());
    }
    let message = savings_lock_message(&tx.input_did, tx.amount, unlock_at, nonce);
    require_account_signature(store, &tx.input_did, &message, signature)?;
    require_next_nonce(store, tx, nonce)?;
    require_spendable(store, tx)
}

pub fn apply_savings_release(
    store: &dyn BlockStore,
    tx: &Transaction,
    owner: &str,
    lock_id: &str,
    nonce: u64,
    signature: &str,
) -> StorageResult<()> {
    let lock = store
        .read_transaction(lock_id)
        .ok()
        .filter(|lock| lock.state != INVALID_PAYLOAD && lock.input_did == owner)
        .ok_or_else(|| invalid(tx, format!("{owner} holds no lock {lock_id}")))?;
    let Some(TxPayload::SavingsLock { unlock_at, .. }) = lock.payload else {
        return Err(invalid(tx, format!("{lock_id} is not a savings lock")).into());
    };
    let vault = vault_address(lock_id);
    if tx.input_did != vault || tx.output_recipient != owner {
        return Err(invalid(tx, format!("a release moves {vault} to {owner}")).into());
    }
    let locked = store.calculate_balance(&vault)?;
    if locked == 0 || tx.amount != locked {
        return Err(invalid(
            tx,
            format!("releases {} but {vault} holds {locked}", tx.amount),
        )
        .into());
    }
    let block_time = store.read_block(tx.block_height)?.timestamp;
    if block_time < unlock_at {
        return Err(invalid(
            tx,
            format!("{lock_id} is locked until {unlock_at}, block time is {block_time}"),
        )
        .into());
    }
    let message = savings_release_message(owner, lock_id, nonce);
    require_account_signature(store, owner, &message, signature)?;
    require_next_nonce(store, tx, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::did::did_from_pubkey_hex;
    use crate::identity::signing::{
        MlDsaSigningProvider, SigningAlgorithm, SigningProvider, SoftwareSigningProvider,
    };
    use crate::storage::traits::{Block, IdentityRecord};
    use crate::storage::MemoryStore;

    struct Account {
        provider: Box<dyn SigningProvider>,
        did: String,
    }

    impl Account {
        fn on(store: &MemoryStore, provider: Box<dyn SigningProvider>) -> Self {
            let public_key = hex::encode(provider.public_key());
            let did = did_from_pubkey_hex(&public_key);
            store
                .write_identity(&IdentityRecord {
                    did: did.clone(),
                    public_key,
                    created_at: 1,
                    updated_at: 1,
                    status: "active".to_string(),
                    migrated_from: None,
                    signature_algorithm: None,
                    civil_anchors: Vec::new(),
                    recovery_commitment: None,
                    vault_entries: Vec::new(),
                    secondary_key: None,
                })
                .unwrap();
            Self { provider, did }
        }

        fn sign(&self, message: &str) -> String {
            hex::encode(self.provider.sign(message.as_bytes()).unwrap())
        }
    }

    struct Chain {
        store: MemoryStore,
        height: std::cell::Cell<u64>,
    }

    impl Chain {
        fn new() -> Self {
            Self {
                store: MemoryStore::new(),
                height: std::cell::Cell::new(0),
            }
        }

        fn commit_at(&self, timestamp: u64, transactions: Vec<Transaction>) {
            let height = self.height.get() + 1;
            self.height.set(height);
            let block = Block {
                height,
                timestamp,
                parent_hash: [0; 32],
                merkle_root: [0; 32],
                transactions: transactions.iter().map(|tx| tx.id.clone()).collect(),
                proposer: "byzantine-leader".to_string(),
                signature: vec![],
                signature_algorithm: SigningAlgorithm::MlDsa65,
                endorsements: vec![],
                secondary_signature: None,
                secondary_signature_algorithm: None,
                hash_algorithm: Default::default(),
                orderer_signature: None,
                commit_qc: None,
                transaction_data: transactions,
            };
            crate::mining::persist_block(&self.store, &block).unwrap();
        }

        fn commit(&self, transactions: Vec<Transaction>) {
            self.commit_at(1_000, transactions);
        }

        fn state_of(&self, id: &str) -> String {
            self.store.read_transaction(id).unwrap().state
        }

        fn balance(&self, address: &str) -> u64 {
            self.store.calculate_balance(address).unwrap()
        }
    }

    fn tx(id: &str, from: &str, to: &str, amount: u64, payload: TxPayload) -> Transaction {
        Transaction {
            id: id.to_string(),
            block_height: 0,
            timestamp: 1_000,
            input_did: from.to_string(),
            output_recipient: to.to_string(),
            amount,
            state: "pending".to_string(),
            fee: 0,
            payload: Some(payload),
        }
    }

    fn funded(chain: &Chain, account: &Account, amount: u64) {
        chain.commit(vec![Transaction {
            payload: None,
            ..tx(
                &format!("reward-{}", &account.did[9..17]),
                "rewards",
                &account.did,
                amount,
                TxPayload::SignedTransfer {
                    nonce: 0,
                    signature: String::new(),
                },
            )
        }]);
    }

    fn transfer(
        id: &str,
        from: &Account,
        to: &str,
        amount: u64,
        nonce: u64,
        signer: &Account,
    ) -> Transaction {
        let signature = signer.sign(&transfer_message(&from.did, to, amount, nonce));
        tx(
            id,
            &from.did,
            to,
            amount,
            TxPayload::SignedTransfer { nonce, signature },
        )
    }

    #[test]
    fn a_block_cannot_move_value_without_the_owner_signature() {
        let chain = Chain::new();
        let alice = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        let mallory = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        funded(&chain, &alice, 100);

        chain.commit(vec![
            transfer("forged", &alice, &mallory.did, 60, 0, &mallory),
            tx(
                "unsigned",
                &alice.did,
                &mallory.did,
                60,
                TxPayload::SignedTransfer {
                    nonce: 0,
                    signature: String::new(),
                },
            ),
        ]);
        assert_eq!(chain.state_of("forged"), INVALID_PAYLOAD);
        assert_eq!(chain.state_of("unsigned"), INVALID_PAYLOAD);
        assert_eq!(
            (chain.balance(&alice.did), chain.balance(&mallory.did)),
            (100, 0)
        );

        chain.commit(vec![transfer(
            "signed",
            &alice,
            &mallory.did,
            60,
            0,
            &alice,
        )]);
        assert_eq!(chain.state_of("signed"), "confirmed");
        assert_eq!(
            (chain.balance(&alice.did), chain.balance(&mallory.did)),
            (40, 60)
        );
    }

    #[test]
    fn a_signed_transfer_is_applied_once_and_never_beyond_the_balance() {
        let chain = Chain::new();
        let alice = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        let bob = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        funded(&chain, &alice, 100);
        let first = transfer("first", &alice, &bob.did, 30, 0, &alice);
        chain.commit(vec![first.clone()]);
        chain.commit(vec![Transaction {
            id: "replayed".to_string(),
            ..first
        }]);
        chain.commit(vec![transfer("overspend", &alice, &bob.did, 80, 1, &alice)]);
        assert_eq!(chain.state_of("first"), "confirmed");
        assert_eq!(chain.state_of("replayed"), INVALID_PAYLOAD);
        assert_eq!(chain.state_of("overspend"), INVALID_PAYLOAD);
        assert_eq!(
            (chain.balance(&alice.did), chain.balance(&bob.did)),
            (70, 30)
        );
    }

    #[test]
    fn only_the_listed_historical_mint_passes_without_a_kept_signature() {
        let chain = Chain::new();
        let bob = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        let unsigned_mint = |id: &str| {
            tx(
                id,
                MINT_ACCOUNT,
                &bob.did,
                100_000,
                TxPayload::SignedTransfer {
                    nonce: 0,
                    signature: String::new(),
                },
            )
        };
        chain.commit(vec![unsigned_mint("b2d3ae7d-bc8b-4c06-be39-f2261c39b398")]);
        chain.commit(vec![unsigned_mint("another-unsigned-mint")]);
        assert_eq!(
            chain.state_of("b2d3ae7d-bc8b-4c06-be39-f2261c39b398"),
            "confirmed"
        );
        assert_eq!(chain.state_of("another-unsigned-mint"), INVALID_PAYLOAD);
        assert_eq!(chain.balance(&bob.did), 100_000);
    }

    #[test]
    fn a_block_cannot_redirect_a_lock_nor_release_it_early_inflated_or_to_someone_else() {
        let chain = Chain::new();
        let alice = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        let mallory = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        funded(&chain, &alice, 100);
        let lock = |id: &str, to: &str| {
            let signature = alice.sign(&savings_lock_message(&alice.did, 50, 5_000, 0));
            tx(
                id,
                &alice.did,
                to,
                50,
                TxPayload::SavingsLock {
                    unlock_at: 5_000,
                    nonce: 0,
                    signature,
                },
            )
        };
        chain.commit(vec![lock("redirected", &mallory.did)]);
        assert_eq!(chain.state_of("redirected"), INVALID_PAYLOAD);
        chain.commit(vec![lock("lock", &vault_address("lock"))]);
        assert_eq!(chain.state_of("lock"), "confirmed");

        let release = |id: &str, to: &str, amount: u64| {
            let signature = alice.sign(&savings_release_message(&alice.did, "lock", 1));
            let payload = TxPayload::SavingsRelease {
                owner: alice.did.clone(),
                lock_id: "lock".to_string(),
                nonce: 1,
                signature,
            };
            tx(id, &vault_address("lock"), to, amount, payload)
        };
        chain.commit_at(4_999, vec![release("early", &alice.did, 50)]);
        chain.commit_at(5_000, vec![release("inflated", &alice.did, 500)]);
        chain.commit_at(5_000, vec![release("diverted", &mallory.did, 50)]);
        for id in ["early", "inflated", "diverted"] {
            assert_eq!(chain.state_of(id), INVALID_PAYLOAD, "{id}");
        }
        assert_eq!(chain.balance(&vault_address("lock")), 50);

        chain.commit_at(5_000, vec![release("released", &alice.did, 50)]);
        assert_eq!(chain.state_of("released"), "confirmed");
        assert_eq!(
            (
                chain.balance(&alice.did),
                chain.balance(&vault_address("lock")),
                chain.balance(&mallory.did)
            ),
            (100, 0, 0)
        );
    }

    #[test]
    fn a_quarantined_algorithm_moves_no_value_at_block_application() {
        let chain = Chain::new();
        let alice = Account::on(&chain.store, Box::new(SoftwareSigningProvider::generate()));
        let bob = Account::on(&chain.store, Box::new(MlDsaSigningProvider::generate()));
        funded(&chain, &alice, 100);
        chain
            .store
            .write_algorithm_quarantine(&crate::crypto::quarantine::AlgorithmQuarantine {
                quarantined: vec![SigningAlgorithm::Ed25519],
                orders: Vec::new(),
            })
            .unwrap();
        chain.commit(vec![transfer("classical", &alice, &bob.did, 10, 0, &alice)]);
        assert_eq!(chain.state_of("classical"), INVALID_PAYLOAD);
        assert_eq!(chain.balance(&bob.did), 0);
    }
}
