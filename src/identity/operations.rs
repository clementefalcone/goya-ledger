use crate::identity::did::{did_from_pubkey_hex, did_matches_pubkey};
use crate::identity::state_version::{is_retired_key, retire_key};
use crate::storage::errors::{StorageError, StorageResult};
use crate::storage::traits::{BlockStore, IdentityRecord, SecondaryKey, SecondaryKeyAlgorithm};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityOpError {
    NotFound(String),
    BadSignature(String),
    Conflict(String),
    Invalid(String),
    Quarantined(crate::identity::signing::SigningAlgorithm),
}

impl std::fmt::Display for IdentityOpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(reason)
            | Self::BadSignature(reason)
            | Self::Conflict(reason)
            | Self::Invalid(reason) => f.write_str(reason),
            Self::Quarantined(algorithm) => write!(
                f,
                "{algorithm} is quarantined: new operations signed with it are refused"
            ),
        }
    }
}

impl From<IdentityOpError> for StorageError {
    fn from(error: IdentityOpError) -> Self {
        StorageError::Other(error.to_string())
    }
}

pub fn register_message(did: &str, recovery_commitment: Option<&str>) -> String {
    match recovery_commitment {
        Some(commitment) => format!("identity:register:{did}:{commitment}"),
        None => format!("identity:register:{did}"),
    }
}

pub fn with_secondary_key(message: String, secondary_key: Option<&SecondaryKey>) -> String {
    match secondary_key {
        Some(key) => format!(
            "{message}:{}:{}",
            secondary_algorithm_name(key.algorithm),
            key.public_key
        ),
        None => message,
    }
}

pub fn upgrade_message(did: &str, secondary_key: &SecondaryKey) -> String {
    with_secondary_key(format!("identity:upgrade:{did}"), Some(secondary_key))
}

fn secondary_algorithm_name(algorithm: SecondaryKeyAlgorithm) -> &'static str {
    match algorithm {
        SecondaryKeyAlgorithm::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
    }
}

fn is_signed_by_secondary(key: &SecondaryKey, message: &str, signature_hex: &str) -> bool {
    match key.algorithm {
        SecondaryKeyAlgorithm::SlhDsaShake128f => crate::signature::verify::verify_slhdsa128f(
            &key.public_key,
            message.as_bytes(),
            signature_hex,
        ),
    }
}

pub struct OwnerSignatures<'a> {
    pub owner: &'a str,
    pub secondary: Option<&'a str>,
}

impl<'a> OwnerSignatures<'a> {
    pub fn owner(owner: &'a str) -> Self {
        Self {
            owner,
            secondary: None,
        }
    }
}

pub fn require_owner(
    store: &dyn BlockStore,
    record: &IdentityRecord,
    message: &str,
    signatures: &OwnerSignatures,
) -> Result<(), IdentityOpError> {
    let is_degraded_to_secondary = record.secondary_key.is_some()
        && matches!(
            require_live_algorithm(store, &record.public_key),
            Err(IdentityOpError::Quarantined(_))
        );
    if !is_degraded_to_secondary {
        require_signature(
            store,
            &record.public_key,
            message,
            signatures.owner,
            &record.did,
        )?;
    }
    require_secondary(
        record.secondary_key.as_ref(),
        message,
        signatures.secondary,
        &record.did,
    )
}

fn require_secondary(
    secondary_key: Option<&SecondaryKey>,
    message: &str,
    secondary_signature: Option<&str>,
    signer: &str,
) -> Result<(), IdentityOpError> {
    let Some(key) = secondary_key else {
        return Ok(());
    };
    if secondary_signature.is_some_and(|signature| is_signed_by_secondary(key, message, signature))
    {
        return Ok(());
    }
    Err(IdentityOpError::BadSignature(format!(
        "{signer} is hybrid: {message:?} also needs a valid {} signature",
        secondary_algorithm_name(key.algorithm)
    )))
}

pub fn revoke_message(did: &str) -> String {
    format!("identity:revoke:{did}")
}

pub fn rotate_message(did: &str, new_public_key: &str, new_recovery_commitment: &str) -> String {
    format!("identity:rotate:{did}:{new_public_key}:{new_recovery_commitment}")
}

pub fn is_signed_by(public_key_hex: &str, message: &str, signature_hex: &str) -> bool {
    crate::signature::verify::infer_algorithm_from_key(public_key_hex).is_some_and(|algorithm| {
        crate::signature::verify_signature(
            algorithm,
            public_key_hex,
            message.as_bytes(),
            signature_hex,
        )
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Write,
    AlreadyApplied,
}

fn read_existing(store: &dyn BlockStore, did: &str) -> Result<IdentityRecord, IdentityOpError> {
    store
        .read_identity(did)
        .map_err(|_| IdentityOpError::NotFound(format!("identity {did} is not registered")))
}

pub fn require_live_algorithm(
    store: &dyn BlockStore,
    public_key_hex: &str,
) -> Result<(), IdentityOpError> {
    match crate::signature::verify::infer_algorithm_from_key(public_key_hex) {
        Some(algorithm) => crate::crypto::quarantine::require_not_quarantined(store, algorithm),
        None => Ok(()),
    }
}

fn require_signature(
    store: &dyn BlockStore,
    public_key_hex: &str,
    message: &str,
    signature_hex: &str,
    signer: &str,
) -> Result<(), IdentityOpError> {
    require_live_algorithm(store, public_key_hex)?;
    if is_signed_by(public_key_hex, message, signature_hex) {
        return Ok(());
    }
    Err(IdentityOpError::BadSignature(format!(
        "signature over {message:?} does not verify against the key of {signer}"
    )))
}

const DIDS_REGISTERED_BEFORE_SIGNATURES_WERE_REQUIRED: &[&str] = &[
    "did:goya:0e9ad72a823d77559c8f893fe6dd24a0ac3acd2347e9e62ae80143b749d755a4ac18768808406824f7c81e7cd96aa3ef3c0d6317e10030b07c27383b30e097e3",
];

fn is_registered_before_signatures_were_required(record: &IdentityRecord) -> bool {
    DIDS_REGISTERED_BEFORE_SIGNATURES_WERE_REQUIRED.contains(&record.did.as_str())
        && record.recovery_commitment.is_none()
        && record.vault_entries.is_empty()
        && record.migrated_from.is_none()
}

pub fn check_register(
    store: &dyn BlockStore,
    record: &IdentityRecord,
    signatures: Option<&OwnerSignatures>,
) -> Result<Change, IdentityOpError> {
    let did = &record.did;
    let registration_rules = [
        (
            did_matches_pubkey(did, &record.public_key),
            format!("did {did} is not derived from its public_key"),
        ),
        (
            record.status == "active",
            format!("new identities must be active, got {:?}", record.status),
        ),
        (
            record.civil_anchors.is_empty(),
            format!("identity {did} cannot register with a civil anchor; an issuer binds it afterwards"),
        ),
        (
            record.vault_entries.is_empty(),
            format!("identity {did} cannot register with vault entries; signed vault operations add them afterwards"),
        ),
        (
            record.migrated_from.is_none(),
            format!("identity {did} cannot register as migrated from another identity"),
        ),
        (
            record.created_at == record.updated_at,
            format!("identity {did} must register with created_at equal to updated_at"),
        ),
        (
            is_label_of_key(record.signature_algorithm.as_deref(), &record.public_key),
            format!(
                "signature_algorithm {:?} of {did} does not name the algorithm of its public_key",
                record.signature_algorithm
            ),
        ),
        (
            record.recovery_commitment.as_deref() != Some(did.as_str()),
            format!("recovery commitment of {did} must not be its own signing key"),
        ),
        (
            record.secondary_key.is_none() || is_ml_dsa_key(&record.public_key),
            format!("hybrid identity {did} needs an ML-DSA-65 primary key"),
        ),
    ];
    if let Some((_, reason)) = registration_rules.into_iter().find(|(holds, _)| !holds) {
        return Err(IdentityOpError::Invalid(reason));
    }
    require_live_algorithm(store, &record.public_key)?;
    let message = with_secondary_key(
        register_message(&record.did, record.recovery_commitment.as_deref()),
        record.secondary_key.as_ref(),
    );
    match signatures {
        Some(signatures) => require_owner(store, record, &message, signatures)?,
        None if is_registered_before_signatures_were_required(record) => {}
        None => {
            return Err(IdentityOpError::BadSignature(format!(
                "registration of {} carries no owner signature",
                record.did
            )))
        }
    }
    match store.read_identity(&record.did) {
        Ok(existing) if existing == *record => Ok(Change::AlreadyApplied),
        Ok(_) => Err(IdentityOpError::Conflict(format!(
            "identity {} already registered",
            record.did
        ))),
        Err(_) => Ok(Change::Write),
    }
}

pub fn check_revoke(
    store: &dyn BlockStore,
    did: &str,
    signatures: &OwnerSignatures,
) -> Result<Change, IdentityOpError> {
    let record = read_existing(store, did)?;
    require_owner(store, &record, &revoke_message(did), signatures)?;
    if record.status == "revoked" {
        return Ok(Change::AlreadyApplied);
    }
    Ok(Change::Write)
}

pub struct RotateRequest<'a> {
    pub did: &'a str,
    pub new_public_key: &'a str,
    pub recovery_public_key: &'a str,
    pub new_recovery_commitment: &'a str,
    pub recovery_signature: &'a str,
    pub new_key_signature: &'a str,
    pub new_secondary_key: Option<&'a SecondaryKey>,
    pub current_secondary_signature: Option<&'a str>,
    pub new_secondary_signature: Option<&'a str>,
}

pub fn check_rotate(
    store: &dyn BlockStore,
    request: &RotateRequest,
) -> Result<Change, IdentityOpError> {
    let record = read_existing(store, request.did)?;
    if record.public_key == request.new_public_key
        && record.recovery_commitment.as_deref() == Some(request.new_recovery_commitment)
        && record.secondary_key.as_ref() == request.new_secondary_key
    {
        return Ok(Change::AlreadyApplied);
    }
    if record.secondary_key.is_some() != request.new_secondary_key.is_some() {
        return Err(IdentityOpError::Invalid(format!(
            "identity {} must rotate with a second key exactly when it already has one; a classical identity gains it only by upgrade",
            request.did
        )));
    }
    if record.status != "active" && record.status != "revoked" {
        return Err(IdentityOpError::Conflict(format!(
            "identity {} is {}; only active or revoked identities can rotate",
            request.did, record.status
        )));
    }
    let commitment = record.recovery_commitment.as_deref().ok_or_else(|| {
        IdentityOpError::Conflict(format!(
            "identity {} has no recovery key committed",
            request.did
        ))
    })?;
    let recovery_algorithm =
        crate::signature::verify::infer_algorithm_from_key(request.recovery_public_key);
    if recovery_algorithm != Some(crate::identity::signing::SigningAlgorithm::MlDsa65) {
        return Err(IdentityOpError::Invalid(format!(
            "recovery key of {} must be ML-DSA-65, got {recovery_algorithm:?}",
            request.did
        )));
    }
    if did_from_pubkey_hex(request.recovery_public_key) != commitment {
        return Err(IdentityOpError::BadSignature(format!(
            "recovery key does not match the commitment registered for {}",
            request.did
        )));
    }
    if request.new_recovery_commitment == commitment
        || request.new_recovery_commitment == did_from_pubkey_hex(request.new_public_key)
    {
        return Err(IdentityOpError::Invalid(format!(
            "rotation of {} must commit a fresh recovery key distinct from the new signing key",
            request.did
        )));
    }
    let current_key_id = did_from_pubkey_hex(&record.public_key);
    let new_key_id = did_from_pubkey_hex(request.new_public_key);
    let current_secondary_id = record
        .secondary_key
        .as_ref()
        .map(|key| did_from_pubkey_hex(&key.public_key));
    let new_secondary_id = request
        .new_secondary_key
        .map(|key| did_from_pubkey_hex(&key.public_key));
    for key_id in [new_key_id.as_str(), request.new_recovery_commitment]
        .into_iter()
        .chain(new_secondary_id.as_deref())
    {
        let is_retired = is_retired_key(store, request.did, key_id).map_err(|e| {
            IdentityOpError::Conflict(format!("reading retired keys of {}: {e}", request.did))
        })?;
        if is_retired
            || key_id == request.did
            || key_id == current_key_id
            || current_secondary_id.as_deref() == Some(key_id)
        {
            return Err(IdentityOpError::Conflict(format!(
                "key {key_id} already served identity {}; a rotation only brings keys it never used",
                request.did
            )));
        }
    }
    let message = with_secondary_key(
        rotate_message(
            request.did,
            request.new_public_key,
            request.new_recovery_commitment,
        ),
        request.new_secondary_key,
    );
    require_signature(
        store,
        request.recovery_public_key,
        &message,
        request.recovery_signature,
        &format!("the recovery key of {}", request.did),
    )?;
    require_signature(
        store,
        request.new_public_key,
        &message,
        request.new_key_signature,
        &format!("the new key of {}", request.did),
    )?;
    require_secondary(
        record.secondary_key.as_ref(),
        &message,
        request.current_secondary_signature,
        &format!("the current second key of {}", request.did),
    )?;
    require_secondary(
        request.new_secondary_key,
        &message,
        request.new_secondary_signature,
        &format!("the new second key of {}", request.did),
    )?;
    Ok(Change::Write)
}

fn is_label_of_key(label: Option<&str>, public_key_hex: &str) -> bool {
    let algorithm = crate::signature::verify::infer_algorithm_from_key(public_key_hex);
    label.is_none_or(|label| {
        algorithm.is_some_and(|algorithm| {
            label == format!("{algorithm:?}") || label == algorithm.to_string()
        })
    })
}

pub const REGISTRATION_CLOCK_SKEW_SECS: u64 = 600;

pub fn require_registration_time(
    record: &IdentityRecord,
    registered_at: u64,
) -> Result<(), IdentityOpError> {
    if record.created_at.abs_diff(registered_at) <= REGISTRATION_CLOCK_SKEW_SECS {
        return Ok(());
    }
    Err(IdentityOpError::Invalid(format!(
        "identity {} says it was created at {}, but it is registered at {registered_at}",
        record.did, record.created_at
    )))
}

fn is_ml_dsa_key(public_key_hex: &str) -> bool {
    crate::signature::verify::infer_algorithm_from_key(public_key_hex)
        == Some(crate::identity::signing::SigningAlgorithm::MlDsa65)
}

pub struct UpgradeRequest<'a> {
    pub did: &'a str,
    pub secondary_key: &'a SecondaryKey,
    pub signatures: OwnerSignatures<'a>,
}

pub fn check_upgrade(
    store: &dyn BlockStore,
    request: &UpgradeRequest,
) -> Result<Change, IdentityOpError> {
    let record = read_existing(store, request.did)?;
    match &record.secondary_key {
        Some(key) if key == request.secondary_key => return Ok(Change::AlreadyApplied),
        Some(_) => {
            return Err(IdentityOpError::Conflict(format!(
                "identity {} is already hybrid; its second key changes only by rotation",
                request.did
            )))
        }
        None => {}
    }
    if record.status != "active" {
        return Err(IdentityOpError::Conflict(format!(
            "identity {} is {}; only active identities upgrade",
            request.did, record.status
        )));
    }
    if !is_ml_dsa_key(&record.public_key) {
        return Err(IdentityOpError::Invalid(format!(
            "identity {} is not ML-DSA-65; classical identities are frozen",
            request.did
        )));
    }
    let key_id = did_from_pubkey_hex(&request.secondary_key.public_key);
    let is_retired = is_retired_key(store, request.did, &key_id).map_err(|e| {
        IdentityOpError::Conflict(format!("reading retired keys of {}: {e}", request.did))
    })?;
    if is_retired || key_id == request.did {
        return Err(IdentityOpError::Conflict(format!(
            "key {key_id} already served identity {}",
            request.did
        )));
    }
    let message = upgrade_message(request.did, request.secondary_key);
    require_signature(
        store,
        &record.public_key,
        &message,
        request.signatures.owner,
        request.did,
    )?;
    require_secondary(
        Some(request.secondary_key),
        &message,
        request.signatures.secondary,
        request.did,
    )?;
    Ok(Change::Write)
}

pub fn apply_upgrade(
    store: &dyn BlockStore,
    request: &UpgradeRequest,
    upgraded_at: u64,
) -> StorageResult<()> {
    if check_upgrade(store, request)? == Change::AlreadyApplied {
        return Ok(());
    }
    let record = store.read_identity(request.did)?;
    store.write_identity(&IdentityRecord {
        secondary_key: Some(request.secondary_key.clone()),
        updated_at: upgraded_at,
        ..record
    })
}

pub fn apply_register(
    store: &dyn BlockStore,
    record: &IdentityRecord,
    signatures: Option<&OwnerSignatures>,
) -> StorageResult<()> {
    if check_register(store, record, signatures)? == Change::AlreadyApplied {
        return Ok(());
    }
    store.write_identity(record)
}

pub fn apply_revoke(
    store: &dyn BlockStore,
    did: &str,
    revoked_at: u64,
    signatures: &OwnerSignatures,
) -> StorageResult<()> {
    if check_revoke(store, did, signatures)? == Change::AlreadyApplied {
        return Ok(());
    }
    let record = store.read_identity(did)?;
    store.write_identity(&IdentityRecord {
        status: "revoked".to_string(),
        updated_at: revoked_at,
        ..record
    })
}

pub fn apply_rotate(
    store: &dyn BlockStore,
    request: &RotateRequest,
    rotated_at: u64,
) -> StorageResult<()> {
    if check_rotate(store, request)? == Change::AlreadyApplied {
        return Ok(());
    }
    let record = store.read_identity(request.did)?;
    retire_key(store, request.did, &did_from_pubkey_hex(&record.public_key))?;
    if let Some(commitment) = &record.recovery_commitment {
        retire_key(store, request.did, commitment)?;
    }
    if let Some(key) = &record.secondary_key {
        retire_key(store, request.did, &did_from_pubkey_hex(&key.public_key))?;
    }
    let new_algorithm = crate::signature::verify::infer_algorithm_from_key(request.new_public_key);
    store.write_identity(&IdentityRecord {
        public_key: request.new_public_key.to_string(),
        recovery_commitment: Some(request.new_recovery_commitment.to_string()),
        secondary_key: request.new_secondary_key.cloned(),
        status: "active".to_string(),
        updated_at: rotated_at,
        signature_algorithm: new_algorithm.map(|algorithm| format!("{algorithm:?}")),
        ..record
    })
}

pub fn wallet_address_of(public_key_hex: &str) -> Option<String> {
    let public_key = hex::decode(public_key_hex).ok()?;
    let digest =
        crate::crypto::hasher::hash_with(crate::crypto::hasher::HashAlgorithm::Sha256, &public_key);
    Some(hex::encode(&digest[..20]))
}

pub fn key_controls_did(store: &dyn BlockStore, did: &str, public_key: &str) -> bool {
    let wallet_address = did
        .strip_prefix("did:goya:")
        .filter(|rest| rest.len() == 40);
    if let Some(address) = wallet_address {
        return wallet_address_of(public_key).as_deref() == Some(address);
    }
    key_controls_identity(store, did, public_key)
}

pub fn key_controls_identity(store: &dyn BlockStore, did: &str, public_key: &str) -> bool {
    match store.read_identity(did) {
        Ok(record) => record.status == "active" && record.public_key == public_key,
        Err(StorageError::IdentityNotFound(_)) => did_matches_pubkey(did, public_key),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::signing::{
        MlDsaSigningProvider, SigningProvider, SoftwareSigningProvider,
    };
    use crate::storage::MemoryStore;

    struct Owner {
        provider: Box<dyn SigningProvider>,
        did: String,
        public_key: String,
    }

    impl Owner {
        fn from(provider: Box<dyn SigningProvider>) -> Self {
            let public_key = hex::encode(provider.public_key());
            let did = did_from_pubkey_hex(&public_key);
            Self {
                provider,
                did,
                public_key,
            }
        }

        fn ed25519() -> Self {
            Self::from(Box::new(SoftwareSigningProvider::generate()))
        }

        fn ml_dsa() -> Self {
            Self::from(Box::new(MlDsaSigningProvider::generate()))
        }

        fn sign(&self, message: &str) -> String {
            hex::encode(self.provider.sign(message.as_bytes()).unwrap())
        }

        fn record(&self) -> IdentityRecord {
            IdentityRecord {
                did: self.did.clone(),
                public_key: self.public_key.clone(),
                created_at: 10,
                updated_at: 10,
                status: "active".to_string(),
                migrated_from: None,
                signature_algorithm: None,
                civil_anchors: Vec::new(),
                recovery_commitment: None,
                secondary_key: None,
                vault_entries: Vec::new(),
            }
        }

        fn register_on(&self, store: &dyn BlockStore) {
            let signature = self.sign(&register_message(&self.did, None));
            apply_register(
                store,
                &self.record(),
                Some(&OwnerSignatures::owner(&signature)),
            )
            .unwrap();
        }
    }

    struct Rotation {
        did: String,
        new_public_key: String,
        recovery_public_key: String,
        new_recovery_commitment: String,
        recovery_signature: String,
        new_key_signature: String,
    }

    impl Rotation {
        fn signed(owner: &Owner, recovery: &Owner, successor: &Owner, next: &Owner) -> Self {
            let message = rotate_message(&owner.did, &successor.public_key, &next.did);
            Self {
                did: owner.did.clone(),
                new_public_key: successor.public_key.clone(),
                recovery_public_key: recovery.public_key.clone(),
                new_recovery_commitment: next.did.clone(),
                recovery_signature: recovery.sign(&message),
                new_key_signature: successor.sign(&message),
            }
        }

        fn request(&self) -> RotateRequest<'_> {
            RotateRequest {
                did: &self.did,
                new_public_key: &self.new_public_key,
                recovery_public_key: &self.recovery_public_key,
                new_recovery_commitment: &self.new_recovery_commitment,
                recovery_signature: &self.recovery_signature,
                new_secondary_key: None,
                current_secondary_signature: None,
                new_secondary_signature: None,
                new_key_signature: &self.new_key_signature,
            }
        }
    }

    fn register_with_recovery(store: &dyn BlockStore, owner: &Owner, recovery: &Owner) {
        let record = IdentityRecord {
            recovery_commitment: Some(recovery.did.clone()),
            ..owner.record()
        };
        let signature = owner.sign(&register_message(&owner.did, Some(&recovery.did)));
        apply_register(store, &record, Some(&OwnerSignatures::owner(&signature))).unwrap();
    }

    #[test]
    fn signature_check_accepts_owner_and_rejects_stranger() {
        let owner = Owner::ml_dsa();
        let stranger = Owner::ml_dsa();
        let message = register_message(&owner.did, None);
        assert!(is_signed_by(
            &owner.public_key,
            &message,
            &owner.sign(&message)
        ));
        assert!(!is_signed_by(
            &owner.public_key,
            &message,
            &stranger.sign(&message)
        ));
    }

    #[test]
    fn register_rejects_signature_from_another_key() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let attacker = Owner::ed25519();
        let forged = attacker.sign(&register_message(&owner.did, None));
        let result = apply_register(
            &store,
            &owner.record(),
            Some(&OwnerSignatures::owner(&forged)),
        );
        assert!(result.is_err());
        assert!(store.read_identity(&owner.did).is_err());
    }

    #[test]
    fn register_rejects_did_not_derived_from_key() {
        let store = MemoryStore::new();
        let victim = Owner::ed25519();
        let attacker = Owner::ed25519();
        let record = IdentityRecord {
            public_key: attacker.public_key.clone(),
            ..victim.record()
        };
        let signature = attacker.sign(&register_message(&victim.did, None));
        assert!(
            apply_register(&store, &record, Some(&OwnerSignatures::owner(&signature))).is_err()
        );
    }

    #[test]
    fn register_rejects_non_active_status() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let record = IdentityRecord {
            status: "revoked".to_string(),
            ..owner.record()
        };
        let signature = owner.sign(&register_message(&owner.did, None));
        assert!(matches!(
            check_register(&store, &record, Some(&OwnerSignatures::owner(&signature))),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn register_cannot_claim_a_civil_anchor() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let record = IdentityRecord {
            civil_anchors: vec![crate::storage::traits::CivilAnchor {
                issuer_did: "did:goya:issuer".to_string(),
                anchor: "ab".repeat(32),
            }],
            ..owner.record()
        };
        let signature = owner.sign(&register_message(&owner.did, None));
        assert!(matches!(
            check_register(&store, &record, Some(&OwnerSignatures::owner(&signature))),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn register_rejects_fields_its_signature_does_not_cover() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let signature = owner.sign(&register_message(&owner.did, None));
        let unsigned_changes = [
            IdentityRecord {
                vault_entries: vec![crate::storage::traits::VaultEntry {
                    entry_id: "ab01".to_string(),
                    kind: crate::storage::traits::VaultEntryKind::Device,
                    label: "injected".to_string(),
                    sealed_key: "ab".repeat(32),
                    added_at: 10,
                    revoked_at: None,
                }],
                ..owner.record()
            },
            IdentityRecord {
                migrated_from: Some("did:goya:other".to_string()),
                ..owner.record()
            },
            IdentityRecord {
                updated_at: 11,
                ..owner.record()
            },
            IdentityRecord {
                signature_algorithm: Some("MlDsa65".to_string()),
                ..owner.record()
            },
        ];
        for record in unsigned_changes {
            assert!(
                matches!(
                    check_register(&store, &record, Some(&OwnerSignatures::owner(&signature))),
                    Err(IdentityOpError::Invalid(_))
                ),
                "{record:?}"
            );
        }
        let labelled = IdentityRecord {
            signature_algorithm: Some("Ed25519".to_string()),
            ..owner.record()
        };
        assert_eq!(
            check_register(&store, &labelled, Some(&OwnerSignatures::owner(&signature))).unwrap(),
            Change::Write
        );
    }

    #[test]
    fn registration_time_must_match_the_record_within_the_clock_skew() {
        let record = Owner::ed25519().record();
        assert!(require_registration_time(&record, 10 + REGISTRATION_CLOCK_SKEW_SECS).is_ok());
        assert!(matches!(
            require_registration_time(&record, 11 + REGISTRATION_CLOCK_SKEW_SECS),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn register_twice_with_same_record_is_idempotent() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        owner.register_on(&store);
        owner.register_on(&store);
        assert_eq!(store.read_identity(&owner.did).unwrap(), owner.record());
    }

    #[test]
    fn register_rejects_different_record_for_existing_did() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        owner.register_on(&store);
        let altered = IdentityRecord {
            created_at: 99,
            updated_at: 99,
            ..owner.record()
        };
        let signature = owner.sign(&register_message(&owner.did, None));
        assert!(matches!(
            check_register(&store, &altered, Some(&OwnerSignatures::owner(&signature))),
            Err(IdentityOpError::Conflict(_))
        ));
    }

    #[test]
    fn revoke_marks_identity_revoked_at_given_time() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        owner.register_on(&store);
        let signature = owner.sign(&revoke_message(&owner.did));
        apply_revoke(&store, &owner.did, 500, &OwnerSignatures::owner(&signature)).unwrap();
        let record = store.read_identity(&owner.did).unwrap();
        assert_eq!(record.status, "revoked");
        assert_eq!(record.updated_at, 500);
    }

    #[test]
    fn revoke_rejects_signature_from_another_key() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let thief = Owner::ed25519();
        owner.register_on(&store);
        let forged = thief.sign(&revoke_message(&owner.did));
        assert!(matches!(
            check_revoke(&store, &owner.did, &OwnerSignatures::owner(&forged)),
            Err(IdentityOpError::BadSignature(_))
        ));
        assert_eq!(store.read_identity(&owner.did).unwrap().status, "active");
    }

    #[test]
    fn revoke_of_unknown_did_is_not_found() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let signature = owner.sign(&revoke_message(&owner.did));
        assert!(matches!(
            check_revoke(&store, &owner.did, &OwnerSignatures::owner(&signature)),
            Err(IdentityOpError::NotFound(_))
        ));
    }

    #[test]
    fn revoke_twice_is_idempotent_and_keeps_first_time() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        owner.register_on(&store);
        let signature = owner.sign(&revoke_message(&owner.did));
        apply_revoke(&store, &owner.did, 500, &OwnerSignatures::owner(&signature)).unwrap();
        apply_revoke(&store, &owner.did, 900, &OwnerSignatures::owner(&signature)).unwrap();
        assert_eq!(store.read_identity(&owner.did).unwrap().updated_at, 500);
    }

    #[test]
    fn unregistered_did_is_controlled_only_by_the_key_it_derives_from() {
        let store = MemoryStore::new();
        let (owner, stranger) = (Owner::ml_dsa(), Owner::ml_dsa());
        assert!(key_controls_did(&store, &owner.did, &owner.public_key));
        assert!(!key_controls_did(&store, &owner.did, &stranger.public_key));
    }

    #[test]
    fn wallet_address_did_is_controlled_only_by_its_wallet_key() {
        let store = MemoryStore::new();
        let (owner, stranger) = (Owner::ed25519(), Owner::ed25519());
        let wallet_did = format!("did:goya:{}", wallet_address_of(&owner.public_key).unwrap());
        assert!(key_controls_did(&store, &wallet_did, &owner.public_key));
        assert!(!key_controls_did(&store, &wallet_did, &stranger.public_key));
        assert!(!key_controls_did(
            &store,
            "did:goya:0000000000000000000000000000000000000000",
            &owner.public_key
        ));
    }

    #[test]
    fn wallet_address_did_does_not_control_an_identity() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        let wallet_did = format!("did:goya:{}", wallet_address_of(&owner.public_key).unwrap());
        assert!(!key_controls_identity(
            &store,
            &wallet_did,
            &owner.public_key
        ));
        assert!(key_controls_identity(&store, &owner.did, &owner.public_key));
    }

    #[test]
    fn rotated_did_is_controlled_by_new_key_and_not_by_first_key() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        assert!(key_controls_did(&store, &owner.did, &owner.public_key));
        apply_rotate(
            &store,
            &Rotation::signed(&owner, &recovery, &successor, &next).request(),
            700,
        )
        .unwrap();
        assert!(key_controls_did(&store, &owner.did, &successor.public_key));
        assert!(!key_controls_did(&store, &owner.did, &owner.public_key));
    }

    #[test]
    fn revoked_did_is_controlled_by_no_key() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        owner.register_on(&store);
        let revocation = owner.sign(&revoke_message(&owner.did));
        apply_revoke(
            &store,
            &owner.did,
            500,
            &OwnerSignatures::owner(&revocation),
        )
        .unwrap();
        assert!(!key_controls_did(&store, &owner.did, &owner.public_key));
    }

    #[test]
    fn register_signature_must_cover_recovery_commitment() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        let swapped_in = Owner::ml_dsa();
        let record = IdentityRecord {
            recovery_commitment: Some(swapped_in.did.clone()),
            ..owner.record()
        };
        let signature_without_commitment = owner.sign(&register_message(&owner.did, None));
        assert!(matches!(
            check_register(
                &store,
                &record,
                Some(&OwnerSignatures::owner(&signature_without_commitment))
            ),
            Err(IdentityOpError::BadSignature(_))
        ));
    }

    #[test]
    fn register_rejects_recovery_commitment_to_own_signing_key() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        let record = IdentityRecord {
            recovery_commitment: Some(owner.did.clone()),
            ..owner.record()
        };
        let signature = owner.sign(&register_message(&owner.did, Some(&owner.did)));
        assert!(matches!(
            check_register(&store, &record, Some(&OwnerSignatures::owner(&signature))),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn rotate_replaces_key_and_keeps_did() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let rotation = Rotation::signed(&owner, &recovery, &successor, &next);
        apply_rotate(&store, &rotation.request(), 700).unwrap();

        let record = store.read_identity(&owner.did).unwrap();
        assert_eq!(record.did, owner.did);
        assert_eq!(record.public_key, successor.public_key);
        assert_eq!(
            record.recovery_commitment.as_deref(),
            Some(next.did.as_str())
        );
        assert_eq!(record.status, "active");
        assert_eq!(record.updated_at, 700);
        assert!(store.read_identity(&successor.did).is_err());
    }

    #[test]
    fn rotate_kills_the_previous_key() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        apply_rotate(
            &store,
            &Rotation::signed(&owner, &recovery, &successor, &next).request(),
            700,
        )
        .unwrap();
        let stolen_key_revocation = owner.sign(&revoke_message(&owner.did));
        assert!(matches!(
            check_revoke(
                &store,
                &owner.did,
                &OwnerSignatures::owner(&stolen_key_revocation)
            ),
            Err(IdentityOpError::BadSignature(_))
        ));
    }

    #[test]
    fn rotate_rejects_thief_holding_the_current_key() {
        let store = MemoryStore::new();
        let (owner, recovery, thief_key, thief_next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let rotation = Rotation::signed(&owner, &owner, &thief_key, &thief_next);
        assert!(matches!(
            check_rotate(&store, &rotation.request()),
            Err(IdentityOpError::BadSignature(_))
        ));
        assert_eq!(
            store.read_identity(&owner.did).unwrap().public_key,
            owner.public_key
        );
    }

    #[test]
    fn rotate_rejects_recovery_key_that_was_not_committed() {
        let store = MemoryStore::new();
        let (owner, recovery, impostor, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let rotation = Rotation::signed(&owner, &impostor, &successor, &next);
        assert!(matches!(
            check_rotate(&store, &rotation.request()),
            Err(IdentityOpError::BadSignature(_))
        ));
    }

    #[test]
    fn rotate_rejects_identity_without_recovery_commitment() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        owner.register_on(&store);
        let rotation = Rotation::signed(&owner, &recovery, &successor, &next);
        assert!(matches!(
            check_rotate(&store, &rotation.request()),
            Err(IdentityOpError::Conflict(_))
        ));
    }

    #[test]
    fn rotate_rejects_classical_recovery_key() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ed25519(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let rotation = Rotation::signed(&owner, &recovery, &successor, &next);
        assert!(matches!(
            check_rotate(&store, &rotation.request()),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn rotate_requires_a_fresh_recovery_commitment() {
        let store = MemoryStore::new();
        let (owner, recovery, successor) = (Owner::ml_dsa(), Owner::ml_dsa(), Owner::ml_dsa());
        register_with_recovery(&store, &owner, &recovery);
        let reused = Rotation::signed(&owner, &recovery, &successor, &recovery);
        assert!(matches!(
            check_rotate(&store, &reused.request()),
            Err(IdentityOpError::Invalid(_))
        ));
        let self_recovering = Rotation::signed(&owner, &recovery, &successor, &successor);
        assert!(matches!(
            check_rotate(&store, &self_recovering.request()),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn rotate_rejects_successor_that_did_not_sign() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let mut rotation = Rotation::signed(&owner, &recovery, &successor, &next);
        rotation.new_key_signature = rotation.recovery_signature.clone();
        assert!(matches!(
            check_rotate(&store, &rotation.request()),
            Err(IdentityOpError::BadSignature(_))
        ));
    }

    #[test]
    fn rotate_restores_a_revoked_identity() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let revocation = owner.sign(&revoke_message(&owner.did));
        apply_revoke(
            &store,
            &owner.did,
            500,
            &OwnerSignatures::owner(&revocation),
        )
        .unwrap();
        apply_rotate(
            &store,
            &Rotation::signed(&owner, &recovery, &successor, &next).request(),
            700,
        )
        .unwrap();
        let record = store.read_identity(&owner.did).unwrap();
        assert_eq!(record.status, "active");
        assert_eq!(record.public_key, successor.public_key);
    }

    #[test]
    fn rotate_twice_is_idempotent() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let rotation = Rotation::signed(&owner, &recovery, &successor, &next);
        apply_rotate(&store, &rotation.request(), 700).unwrap();
        apply_rotate(&store, &rotation.request(), 800).unwrap();
        assert_eq!(store.read_identity(&owner.did).unwrap().updated_at, 700);
    }

    #[test]
    fn rotation_refuses_a_spent_recovery_commitment() {
        let store = MemoryStore::new();
        let (owner, recovery_a, first_key, recovery_b, last_key) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery_a);
        let first = Rotation::signed(&owner, &recovery_a, &first_key, &recovery_b);
        apply_rotate(&store, &first.request(), 700).unwrap();
        let back = Rotation::signed(&owner, &recovery_b, &last_key, &recovery_a);
        assert!(matches!(
            check_rotate(&store, &back.request()),
            Err(IdentityOpError::Conflict(_))
        ));
    }

    #[test]
    fn a_revoked_identity_cannot_rotate_back_to_its_own_key() {
        let store = MemoryStore::new();
        let (owner, recovery, next) = (Owner::ml_dsa(), Owner::ml_dsa(), Owner::ml_dsa());
        register_with_recovery(&store, &owner, &recovery);
        let revocation = owner.sign(&revoke_message(&owner.did));
        apply_revoke(
            &store,
            &owner.did,
            500,
            &OwnerSignatures::owner(&revocation),
        )
        .unwrap();
        let same_key = Rotation::signed(&owner, &recovery, &owner, &next);
        assert!(matches!(
            check_rotate(&store, &same_key.request()),
            Err(IdentityOpError::Conflict(_))
        ));
    }

    #[test]
    fn an_old_revocation_stays_dead_after_recovery() {
        let store = MemoryStore::new();
        let (owner, recovery, successor, next) = (
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
            Owner::ml_dsa(),
        );
        register_with_recovery(&store, &owner, &recovery);
        let revocation = owner.sign(&revoke_message(&owner.did));
        apply_revoke(
            &store,
            &owner.did,
            500,
            &OwnerSignatures::owner(&revocation),
        )
        .unwrap();
        let recovered = Rotation::signed(&owner, &recovery, &successor, &next);
        apply_rotate(&store, &recovered.request(), 700).unwrap();
        assert!(matches!(
            check_revoke(&store, &owner.did, &OwnerSignatures::owner(&revocation)),
            Err(IdentityOpError::BadSignature(_))
        ));
    }

    fn legacy_unsigned_record() -> IdentityRecord {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/legacy_unsigned_registration.json"
        ))
        .unwrap()
    }

    #[test]
    fn replay_accepts_the_mainnet_registration_made_before_signatures_were_required() {
        let store = MemoryStore::new();
        let record = legacy_unsigned_record();
        apply_register(&store, &record, None).unwrap();
        assert_eq!(store.read_identity(&record.did).unwrap(), record);
    }

    #[test]
    fn replay_rejects_the_legacy_did_with_a_recovery_commitment_added() {
        let store = MemoryStore::new();
        let mut record = legacy_unsigned_record();
        record.recovery_commitment = Some("did:goya:attacker".to_string());
        assert!(apply_register(&store, &record, None).is_err());
    }

    #[test]
    fn register_without_signature_is_rejected_for_any_other_did() {
        let store = MemoryStore::new();
        let owner = Owner::ed25519();
        assert!(apply_register(&store, &owner.record(), None).is_err());
    }

    struct SecondKey {
        keypair: pqc_crypto_module::slhdsa::SlhDsaKeyPair,
        key: SecondaryKey,
    }

    impl SecondKey {
        fn generate() -> Self {
            let keypair = pqc_crypto_module::slhdsa::generate_keypair_128f_raw();
            let key = SecondaryKey {
                algorithm: SecondaryKeyAlgorithm::SlhDsaShake128f,
                public_key: hex::encode(keypair.public_key.as_bytes()),
            };
            Self { keypair, key }
        }

        fn sign(&self, message: &str) -> String {
            hex::encode(
                pqc_crypto_module::slhdsa::sign_message_128f_raw(
                    &self.keypair.private_key,
                    message.as_bytes(),
                )
                .unwrap()
                .as_bytes(),
            )
        }
    }

    struct UpgradeSignatures {
        owner: String,
        secondary: Option<String>,
    }

    impl UpgradeSignatures {
        fn by(did: &str, key: &SecondKey, owner: &Owner, secondary: Option<&SecondKey>) -> Self {
            let message = upgrade_message(did, &key.key);
            Self {
                owner: owner.sign(&message),
                secondary: secondary.map(|signer| signer.sign(&message)),
            }
        }

        fn request<'a>(&'a self, did: &'a str, key: &'a SecondKey) -> UpgradeRequest<'a> {
            UpgradeRequest {
                did,
                secondary_key: &key.key,
                signatures: OwnerSignatures {
                    owner: &self.owner,
                    secondary: self.secondary.as_deref(),
                },
            }
        }
    }

    fn hybrid_owner(store: &MemoryStore) -> (Owner, SecondKey) {
        let owner = Owner::ml_dsa();
        owner.register_on(store);
        let second = SecondKey::generate();
        let signatures = UpgradeSignatures::by(&owner.did, &second, &owner, Some(&second));
        apply_upgrade(store, &signatures.request(&owner.did, &second), 50).unwrap();
        (owner, second)
    }

    fn is_bad_signature(result: Result<Change, IdentityOpError>) -> bool {
        matches!(result, Err(IdentityOpError::BadSignature(_)))
    }

    #[test]
    fn an_identity_turns_hybrid_once_with_both_keys_and_never_switches_its_second_key() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        owner.register_on(&store);
        let second = SecondKey::generate();
        let stranger = SecondKey::generate();
        let upgrade = |key: &SecondKey, signer: &Owner, secondary: Option<&SecondKey>| {
            let signatures = UpgradeSignatures::by(&owner.did, key, signer, secondary);
            check_upgrade(&store, &signatures.request(&owner.did, key))
        };

        assert!(is_bad_signature(upgrade(&second, &owner, Some(&stranger))));
        assert!(is_bad_signature(upgrade(
            &second,
            &Owner::ml_dsa(),
            Some(&second)
        )));
        assert!(is_bad_signature(upgrade(&second, &owner, None)));
        let signatures = UpgradeSignatures::by(&owner.did, &second, &owner, Some(&second));
        apply_upgrade(&store, &signatures.request(&owner.did, &second), 50).unwrap();
        assert_eq!(
            store.read_identity(&owner.did).unwrap().secondary_key,
            Some(second.key.clone())
        );

        assert_eq!(
            upgrade(&second, &owner, Some(&second)),
            Ok(Change::AlreadyApplied)
        );
        let other = SecondKey::generate();
        assert!(matches!(
            upgrade(&other, &owner, Some(&other)),
            Err(IdentityOpError::Conflict(_))
        ));

        let classical = Owner::ed25519();
        classical.register_on(&store);
        let classical_upgrade =
            UpgradeSignatures::by(&classical.did, &other, &classical, Some(&other));
        assert!(matches!(
            check_upgrade(&store, &classical_upgrade.request(&classical.did, &other)),
            Err(IdentityOpError::Invalid(_))
        ));
    }

    #[test]
    fn a_hybrid_identity_refuses_critical_operations_signed_by_ml_dsa_alone() {
        let store = MemoryStore::new();
        let (owner, second) = hybrid_owner(&store);
        let stranger = SecondKey::generate();
        let revoke = revoke_message(&owner.did);
        let commitment = Owner::ml_dsa().did;
        let commit =
            crate::identity::recovery_commitment::commit_recovery_message(&owner.did, &commitment);
        let revoke_entry =
            crate::identity::vault_entries::revoke_vault_entry_message(&owner.did, "aa01");

        for secondary in [None, Some(stranger.sign(&revoke))] {
            assert!(is_bad_signature(check_revoke(
                &store,
                &owner.did,
                &OwnerSignatures {
                    owner: &owner.sign(&revoke),
                    secondary: secondary.as_deref()
                },
            )));
        }
        assert!(is_bad_signature(
            crate::identity::recovery_commitment::check_commit_recovery(
                &store,
                &crate::identity::recovery_commitment::CommitRecoveryRequest {
                    did: &owner.did,
                    recovery_commitment: &commitment,
                    owner_signature: &owner.sign(&commit),
                    secondary_signature: None,
                },
            )
        ));
        let vault_revocation = |secondary: Option<&str>| {
            crate::identity::vault_entries::check_revoke_vault_entry(
                &store,
                &crate::identity::vault_entries::RevokeVaultEntryRequest {
                    did: &owner.did,
                    entry_id: "aa01",
                    revoked_at: 60,
                    owner_signature: &owner.sign(&revoke_entry),
                    secondary_signature: secondary,
                },
            )
        };
        assert!(is_bad_signature(vault_revocation(None)));
        assert!(matches!(
            vault_revocation(Some(&second.sign(&revoke_entry))),
            Err(IdentityOpError::NotFound(_))
        ));

        assert_eq!(
            check_revoke(
                &store,
                &owner.did,
                &OwnerSignatures {
                    owner: &owner.sign(&revoke),
                    secondary: Some(&second.sign(&revoke))
                },
            ),
            Ok(Change::Write)
        );
    }

    #[test]
    fn a_hybrid_registration_is_bound_to_its_second_key() {
        let store = MemoryStore::new();
        let owner = Owner::ml_dsa();
        let second = SecondKey::generate();
        let thief = SecondKey::generate();
        let record = IdentityRecord {
            secondary_key: Some(second.key.clone()),
            ..owner.record()
        };
        let message = with_secondary_key(register_message(&owner.did, None), Some(&second.key));
        let register = |record: &IdentityRecord, owner_signature: &str, secondary: Option<&str>| {
            check_register(
                &store,
                record,
                Some(&OwnerSignatures {
                    owner: owner_signature,
                    secondary,
                }),
            )
        };

        assert!(is_bad_signature(register(
            &record,
            &owner.sign(&register_message(&owner.did, None)),
            Some(&second.sign(&message))
        )));
        assert!(is_bad_signature(register(
            &record,
            &owner.sign(&message),
            None
        )));
        let stolen = IdentityRecord {
            secondary_key: Some(thief.key.clone()),
            ..owner.record()
        };
        assert!(is_bad_signature(register(
            &stolen,
            &owner.sign(&message),
            Some(&thief.sign(&message))
        )));
        assert_eq!(
            register(&record, &owner.sign(&message), Some(&second.sign(&message))),
            Ok(Change::Write)
        );
    }

    #[test]
    fn a_hybrid_identity_rotates_both_keys_with_its_current_second_key() {
        let store = MemoryStore::new();
        let recovery = Owner::ml_dsa();
        let (owner, second) = hybrid_owner(&store);
        let commit = crate::identity::recovery_commitment::commit_recovery_message(
            &owner.did,
            &recovery.did,
        );
        crate::identity::recovery_commitment::apply_commit_recovery(
            &store,
            &crate::identity::recovery_commitment::CommitRecoveryRequest {
                did: &owner.did,
                recovery_commitment: &recovery.did,
                owner_signature: &owner.sign(&commit),
                secondary_signature: Some(&second.sign(&commit)),
            },
            70,
        )
        .unwrap();
        let successor = Owner::ml_dsa();
        let next = Owner::ml_dsa();
        let new_second = SecondKey::generate();
        let rotation = |new_secondary: Option<&SecondKey>, current_signer: Option<&SecondKey>| {
            let message = with_secondary_key(
                rotate_message(&owner.did, &successor.public_key, &next.did),
                new_secondary.map(|key| &key.key),
            );
            let current_signature = current_signer.map(|key| key.sign(&message));
            let new_signature = new_secondary.map(|key| key.sign(&message));
            let request = RotateRequest {
                did: &owner.did,
                new_public_key: &successor.public_key,
                recovery_public_key: &recovery.public_key,
                new_recovery_commitment: &next.did,
                recovery_signature: &recovery.sign(&message),
                new_key_signature: &successor.sign(&message),
                new_secondary_key: new_secondary.map(|key| &key.key),
                current_secondary_signature: current_signature.as_deref(),
                new_secondary_signature: new_signature.as_deref(),
            };
            apply_rotate(&store, &request, 80)
        };

        assert!(rotation(None, Some(&second)).is_err());
        assert!(rotation(Some(&new_second), None).is_err());
        assert!(rotation(Some(&new_second), Some(&SecondKey::generate())).is_err());
        assert!(rotation(Some(&second), Some(&second)).is_err());
        rotation(Some(&new_second), Some(&second)).unwrap();
        let rotated = store.read_identity(&owner.did).unwrap();
        assert_eq!(rotated.public_key, successor.public_key);
        assert_eq!(rotated.secondary_key, Some(new_second.key.clone()));
    }

    fn quarantine(store: &MemoryStore, algorithm: crate::identity::signing::SigningAlgorithm) {
        store
            .write_algorithm_quarantine(&crate::crypto::quarantine::AlgorithmQuarantine {
                quarantined: vec![algorithm],
                orders: Vec::new(),
            })
            .unwrap();
    }

    const ML_DSA_QUARANTINED: Result<Change, IdentityOpError> = Err(IdentityOpError::Quarantined(
        crate::identity::signing::SigningAlgorithm::MlDsa65,
    ));

    #[test]
    fn while_ml_dsa_is_quarantined_a_hybrid_identity_protects_itself_with_slh_dsa_alone() {
        let store = MemoryStore::new();
        let (owner, second) = hybrid_owner(&store);
        let recovery = Owner::ml_dsa();
        let commit = crate::identity::recovery_commitment::commit_recovery_message(
            &owner.did,
            &recovery.did,
        );
        crate::identity::recovery_commitment::apply_commit_recovery(
            &store,
            &crate::identity::recovery_commitment::CommitRecoveryRequest {
                did: &owner.did,
                recovery_commitment: &recovery.did,
                owner_signature: &owner.sign(&commit),
                secondary_signature: Some(&second.sign(&commit)),
            },
            70,
        )
        .unwrap();
        let classical_pq = Owner::ml_dsa();
        classical_pq.register_on(&store);
        let (uncommitted, uncommitted_second) = hybrid_owner(&store);
        quarantine(&store, crate::identity::signing::SigningAlgorithm::MlDsa65);

        let revoke = revoke_message(&owner.did);
        let revocation = |secondary: Option<&str>| {
            check_revoke(
                &store,
                &owner.did,
                &OwnerSignatures {
                    owner: "",
                    secondary,
                },
            )
        };
        assert!(is_bad_signature(revocation(None)));
        assert!(is_bad_signature(revocation(Some(
            &SecondKey::generate().sign(&revoke)
        ))));
        assert_eq!(revocation(Some(&second.sign(&revoke))), Ok(Change::Write));

        let fresh = Owner::ml_dsa().did;
        let first_commit =
            crate::identity::recovery_commitment::commit_recovery_message(&uncommitted.did, &fresh);
        assert_eq!(
            crate::identity::recovery_commitment::check_commit_recovery(
                &store,
                &crate::identity::recovery_commitment::CommitRecoveryRequest {
                    did: &uncommitted.did,
                    recovery_commitment: &fresh,
                    owner_signature: "",
                    secondary_signature: Some(&uncommitted_second.sign(&first_commit)),
                },
            ),
            Ok(Change::Write)
        );

        let classical_revoke = revoke_message(&classical_pq.did);
        assert_eq!(
            check_revoke(
                &store,
                &classical_pq.did,
                &OwnerSignatures::owner(&classical_pq.sign(&classical_revoke)),
            ),
            ML_DSA_QUARANTINED
        );

        let newcomer = Owner::ml_dsa();
        let newcomer_second = SecondKey::generate();
        let record = IdentityRecord {
            secondary_key: Some(newcomer_second.key.clone()),
            ..newcomer.record()
        };
        let register = with_secondary_key(
            register_message(&newcomer.did, None),
            Some(&newcomer_second.key),
        );
        assert_eq!(
            check_register(
                &store,
                &record,
                Some(&OwnerSignatures {
                    owner: &newcomer.sign(&register),
                    secondary: Some(&newcomer_second.sign(&register)),
                }),
            ),
            ML_DSA_QUARANTINED
        );

        let hijacker = SecondKey::generate();
        let hijack =
            UpgradeSignatures::by(&classical_pq.did, &hijacker, &classical_pq, Some(&hijacker));
        assert_eq!(
            check_upgrade(&store, &hijack.request(&classical_pq.did, &hijacker)),
            ML_DSA_QUARANTINED
        );

        let successor = Owner::ml_dsa();
        let next = Owner::ml_dsa();
        let new_second = SecondKey::generate();
        let message = with_secondary_key(
            rotate_message(&owner.did, &successor.public_key, &next.did),
            Some(&new_second.key),
        );
        assert_eq!(
            check_rotate(
                &store,
                &RotateRequest {
                    did: &owner.did,
                    new_public_key: &successor.public_key,
                    recovery_public_key: &recovery.public_key,
                    new_recovery_commitment: &next.did,
                    recovery_signature: &recovery.sign(&message),
                    new_key_signature: &successor.sign(&message),
                    new_secondary_key: Some(&new_second.key),
                    current_secondary_signature: Some(&second.sign(&message)),
                    new_secondary_signature: Some(&new_second.sign(&message)),
                },
            ),
            ML_DSA_QUARANTINED
        );
    }

    #[test]
    fn a_quarantine_refuses_new_operations_of_its_algorithm_only_and_keeps_what_came_before() {
        let store = MemoryStore::new();
        let earlier = Owner::ed25519();
        earlier.register_on(&store);
        quarantine(&store, crate::identity::signing::SigningAlgorithm::Ed25519);

        assert_eq!(store.read_identity(&earlier.did).unwrap().status, "active");
        let latecomer = Owner::ed25519();
        let signature = latecomer.sign(&register_message(&latecomer.did, None));
        let refused = Err(IdentityOpError::Quarantined(
            crate::identity::signing::SigningAlgorithm::Ed25519,
        ));
        assert_eq!(
            check_register(
                &store,
                &latecomer.record(),
                Some(&OwnerSignatures::owner(&signature))
            ),
            refused
        );
        assert_eq!(
            check_revoke(
                &store,
                &earlier.did,
                &OwnerSignatures::owner(&earlier.sign(&revoke_message(&earlier.did))),
            ),
            refused
        );
        Owner::ml_dsa().register_on(&store);

        store
            .write_algorithm_quarantine(&Default::default())
            .unwrap();
        assert_eq!(
            check_register(
                &store,
                &latecomer.record(),
                Some(&OwnerSignatures::owner(&signature))
            ),
            Ok(Change::Write)
        );
    }
}
