use crate::identity::operations::IdentityOpError;
use crate::identity::signing::SigningAlgorithm;
use crate::storage::errors::StorageResult;
use crate::storage::traits::BlockStore;
use serde::{Deserialize, Serialize};

pub const MAINNET_AUTHORITY_PUBLIC_KEY: &str =
    "c730ac309d1433925f9adda005ef1c5ae8e18a58104624d18f524e3f12693c97";
const REASON_MAX_CHARS: usize = 200;
const QUARANTINABLE: [SigningAlgorithm; 4] = [
    SigningAlgorithm::Ed25519,
    SigningAlgorithm::MlDsa65,
    SigningAlgorithm::EcdsaP256,
    SigningAlgorithm::Rsa,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineAction {
    Quarantine,
    Lift,
}

impl QuarantineAction {
    fn name(self) -> &'static str {
        match self {
            Self::Quarantine => "quarantine",
            Self::Lift => "lift",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineOrder {
    pub action: QuarantineAction,
    pub algorithm: SigningAlgorithm,
    pub sequence: u64,
    pub issued_at: u64,
    pub reason: String,
    pub authority_signature: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmQuarantine {
    pub quarantined: Vec<SigningAlgorithm>,
    pub orders: Vec<QuarantineOrder>,
}

impl AlgorithmQuarantine {
    pub fn last_sequence(&self) -> u64 {
        self.orders.last().map_or(0, |order| order.sequence)
    }

    pub fn is_quarantined(&self, algorithm: SigningAlgorithm) -> bool {
        self.quarantined.contains(&algorithm)
    }
}

pub fn chain_id(store: &dyn BlockStore) -> Result<String, IdentityOpError> {
    store
        .read_block(0)
        .map(|genesis| hex::encode(crate::mining::block_hash(&genesis)))
        .map_err(|_| IdentityOpError::NotFound("genesis block".to_string()))
}

pub fn order_message(chain_id: &str, order: &QuarantineOrder) -> String {
    format!(
        "algorithm-quarantine:{chain_id}:{}:{}:{}:{}:{}",
        order.sequence,
        order.action.name(),
        order.algorithm,
        order.issued_at,
        order.reason
    )
}

fn read_state(store: &dyn BlockStore) -> Result<AlgorithmQuarantine, IdentityOpError> {
    store.read_algorithm_quarantine().map_err(|error| {
        IdentityOpError::Invalid(format!("algorithm quarantine state is unreadable: {error}"))
    })
}

pub fn check_order(
    store: &dyn BlockStore,
    order: &QuarantineOrder,
    authority_public_key: &str,
) -> Result<AlgorithmQuarantine, IdentityOpError> {
    if !QUARANTINABLE.contains(&order.algorithm) {
        return Err(IdentityOpError::Invalid(format!(
            "{} signs no user operation and cannot be quarantined",
            order.algorithm
        )));
    }
    if !(1..=REASON_MAX_CHARS).contains(&order.reason.chars().count()) {
        return Err(IdentityOpError::Invalid(format!(
            "reason must have 1 to {REASON_MAX_CHARS} characters"
        )));
    }
    let message = order_message(&chain_id(store)?, order);
    if !crate::signature::verify::verify_slhdsa128f(
        authority_public_key,
        message.as_bytes(),
        &order.authority_signature,
    ) {
        return Err(IdentityOpError::BadSignature(format!(
            "{message:?} is not signed by the SLH-DSA-SHAKE-128f algorithm authority"
        )));
    }
    let state = read_state(store)?;
    if order.sequence <= state.last_sequence() {
        return Err(IdentityOpError::Conflict(format!(
            "order sequence {} is not after the last applied order {}",
            order.sequence,
            state.last_sequence()
        )));
    }
    let is_quarantined = state.is_quarantined(order.algorithm);
    match order.action {
        QuarantineAction::Quarantine if is_quarantined => Err(IdentityOpError::Conflict(format!(
            "{} is already quarantined",
            order.algorithm
        ))),
        QuarantineAction::Lift if !is_quarantined => Err(IdentityOpError::Conflict(format!(
            "{} is not quarantined",
            order.algorithm
        ))),
        _ => Ok(state),
    }
}

pub fn apply_order(
    store: &dyn BlockStore,
    order: &QuarantineOrder,
    authority_public_key: &str,
) -> StorageResult<()> {
    let mut state = check_order(store, order, authority_public_key)?;
    match order.action {
        QuarantineAction::Quarantine => state.quarantined.push(order.algorithm),
        QuarantineAction::Lift => state.quarantined.retain(|a| *a != order.algorithm),
    }
    state.orders.push(order.clone());
    store.write_algorithm_quarantine(&state)
}

pub fn require_not_quarantined(
    store: &dyn BlockStore,
    algorithm: SigningAlgorithm,
) -> Result<(), IdentityOpError> {
    if read_state(store)?.is_quarantined(algorithm) {
        return Err(IdentityOpError::Quarantined(algorithm));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::traits::Block;
    use crate::storage::MemoryStore;
    use pqc_crypto_module::slhdsa;

    struct Authority {
        keys: slhdsa::SlhDsaKeyPair,
        public_key: String,
    }

    impl Authority {
        fn new() -> Self {
            let keys = slhdsa::generate_keypair_128f_raw();
            let public_key = hex::encode(keys.public_key.as_bytes());
            Self { keys, public_key }
        }

        fn order(
            &self,
            store: &MemoryStore,
            action: QuarantineAction,
            algorithm: SigningAlgorithm,
            sequence: u64,
        ) -> QuarantineOrder {
            let mut order = QuarantineOrder {
                action,
                algorithm,
                sequence,
                issued_at: 1_800_000_000 + sequence,
                reason: "lattice attack published".to_string(),
                authority_signature: String::new(),
            };
            let message = order_message(&chain_id(store).unwrap(), &order);
            order.authority_signature = hex::encode(
                slhdsa::sign_message_128f_raw(&self.keys.private_key, message.as_bytes())
                    .unwrap()
                    .as_bytes(),
            );
            order
        }
    }

    fn chain() -> MemoryStore {
        let store = MemoryStore::new();
        store
            .write_block(&Block {
                height: 0,
                timestamp: 1_700_000_000,
                parent_hash: [0; 32],
                merkle_root: [0; 32],
                transactions: vec![],
                proposer: "genesis".to_string(),
                signature: vec![],
                signature_algorithm: SigningAlgorithm::MlDsa65,
                endorsements: vec![],
                secondary_signature: None,
                secondary_signature_algorithm: None,
                hash_algorithm: Default::default(),
                orderer_signature: None,
                commit_qc: None,
                transaction_data: vec![],
            })
            .unwrap();
        store
    }

    fn is_bad_signature(result: Result<AlgorithmQuarantine, IdentityOpError>) -> bool {
        matches!(result, Err(IdentityOpError::BadSignature(_)))
    }

    #[test]
    fn only_the_slh_dsa_128f_authority_can_order_a_quarantine() {
        let store = chain();
        let authority = Authority::new();
        let order = authority.order(
            &store,
            QuarantineAction::Quarantine,
            SigningAlgorithm::Ed25519,
            1,
        );
        let message = order_message(&chain_id(&store).unwrap(), &order);

        let impostor = Authority::new();
        assert!(is_bad_signature(check_order(
            &store,
            &order,
            &impostor.public_key
        )));

        let ml_dsa = pqc_crypto_module::mldsa::generate_keypair_raw();
        let ml_dsa_signed = QuarantineOrder {
            authority_signature: hex::encode(
                pqc_crypto_module::mldsa::sign_message_raw(&ml_dsa.private_key, message.as_bytes())
                    .unwrap()
                    .as_bytes(),
            ),
            ..order.clone()
        };
        assert!(is_bad_signature(check_order(
            &store,
            &ml_dsa_signed,
            &hex::encode(ml_dsa.public_key.as_bytes())
        )));

        let slh_128s = slhdsa::generate_keypair_raw();
        let slh_128s_signed = QuarantineOrder {
            authority_signature: hex::encode(
                slhdsa::sign_message_raw(&slh_128s.private_key, message.as_bytes())
                    .unwrap()
                    .as_bytes(),
            ),
            ..order.clone()
        };
        assert!(is_bad_signature(check_order(
            &store,
            &slh_128s_signed,
            &hex::encode(slh_128s.public_key.as_bytes())
        )));

        assert!(check_order(&store, &order, &authority.public_key).is_ok());
    }

    #[test]
    fn an_order_is_bound_to_its_chain() {
        let store = chain();
        let authority = Authority::new();
        let order = authority.order(
            &store,
            QuarantineAction::Quarantine,
            SigningAlgorithm::Ed25519,
            1,
        );
        let other_chain = MemoryStore::new();
        other_chain
            .write_block(&Block {
                timestamp: 1_700_000_001,
                ..store.read_block(0).unwrap()
            })
            .unwrap();
        assert!(is_bad_signature(check_order(
            &other_chain,
            &order,
            &authority.public_key
        )));
    }

    #[test]
    fn a_quarantine_is_recorded_lifted_by_another_order_and_never_replayed() {
        let store = chain();
        let authority = Authority::new();
        let quarantine = authority.order(
            &store,
            QuarantineAction::Quarantine,
            SigningAlgorithm::Ed25519,
            1,
        );
        apply_order(&store, &quarantine, &authority.public_key).unwrap();
        assert_eq!(
            require_not_quarantined(&store, SigningAlgorithm::Ed25519),
            Err(IdentityOpError::Quarantined(SigningAlgorithm::Ed25519))
        );
        for untouched in [
            SigningAlgorithm::MlDsa65,
            SigningAlgorithm::EcdsaP256,
            SigningAlgorithm::Rsa,
        ] {
            assert_eq!(require_not_quarantined(&store, untouched), Ok(()));
        }

        assert!(matches!(
            apply_order(&store, &quarantine, &authority.public_key),
            Err(crate::storage::errors::StorageError::Other(_))
        ));
        assert!(matches!(
            check_order(&store, &quarantine, &authority.public_key),
            Err(IdentityOpError::Conflict(_))
        ));

        let lift = authority.order(&store, QuarantineAction::Lift, SigningAlgorithm::Ed25519, 2);
        apply_order(&store, &lift, &authority.public_key).unwrap();
        assert_eq!(
            require_not_quarantined(&store, SigningAlgorithm::Ed25519),
            Ok(())
        );
        assert!(matches!(
            check_order(&store, &lift, &authority.public_key),
            Err(IdentityOpError::Conflict(_))
        ));

        let state = store.read_algorithm_quarantine().unwrap();
        assert_eq!(state.orders, vec![quarantine, lift]);
        assert!(state.quarantined.is_empty());
    }

    #[test]
    fn a_stale_sequence_or_a_redundant_action_is_refused() {
        let store = chain();
        let authority = Authority::new();
        apply_order(
            &store,
            &authority.order(
                &store,
                QuarantineAction::Quarantine,
                SigningAlgorithm::Rsa,
                5,
            ),
            &authority.public_key,
        )
        .unwrap();
        for (action, algorithm, sequence) in [
            (QuarantineAction::Quarantine, SigningAlgorithm::Ed25519, 5),
            (QuarantineAction::Quarantine, SigningAlgorithm::Ed25519, 4),
            (QuarantineAction::Quarantine, SigningAlgorithm::Rsa, 6),
            (QuarantineAction::Lift, SigningAlgorithm::Ed25519, 6),
        ] {
            let order = authority.order(&store, action, algorithm, sequence);
            assert!(
                matches!(
                    check_order(&store, &order, &authority.public_key),
                    Err(IdentityOpError::Conflict(_))
                ),
                "{action:?} {algorithm} at {sequence}"
            );
        }
    }

    #[test]
    fn consensus_seal_algorithm_and_empty_reasons_are_not_orders() {
        let store = chain();
        let authority = Authority::new();
        let seal = authority.order(
            &store,
            QuarantineAction::Quarantine,
            SigningAlgorithm::SlhDsa128s,
            1,
        );
        assert!(matches!(
            check_order(&store, &seal, &authority.public_key),
            Err(IdentityOpError::Invalid(_))
        ));
        let silent = QuarantineOrder {
            reason: String::new(),
            ..authority.order(
                &store,
                QuarantineAction::Quarantine,
                SigningAlgorithm::Ed25519,
                1,
            )
        };
        assert!(matches!(
            check_order(&store, &silent, &authority.public_key),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn an_order_signed_by_the_noble_authority_tool_verifies_on_the_node() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/algorithm_authority_noble_vector.json"
        ))
        .unwrap();
        let order: QuarantineOrder = serde_json::from_value(vector["order"].clone()).unwrap();
        let chain_id = vector["chain_id"].as_str().unwrap();
        let message = order_message(chain_id, &order);
        assert_eq!(message, vector["message"].as_str().unwrap());
        assert!(crate::signature::verify::verify_slhdsa128f(
            vector["authority_public_key"].as_str().unwrap(),
            message.as_bytes(),
            &order.authority_signature,
        ));
        let tampered = order_message(
            chain_id,
            &QuarantineOrder {
                sequence: order.sequence + 1,
                ..order.clone()
            },
        );
        assert!(!crate::signature::verify::verify_slhdsa128f(
            vector["authority_public_key"].as_str().unwrap(),
            tampered.as_bytes(),
            &order.authority_signature,
        ));
    }
}
