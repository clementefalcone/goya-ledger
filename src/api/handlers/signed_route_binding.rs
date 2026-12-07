mod rows;

use crate::api::handlers::channels::get_channel_store;
use crate::api::handlers::oid4vci::{
    AccessTokenStore, CredentialOfferStore, HolderRequest, IssuanceGrant, NonceStore,
    PendingIssuanceStore,
};
use crate::app_state::AppState;
use crate::identity::did::did_from_pubkey_hex;
use crate::identity::issuer_keys::p256_public_jwk;
use crate::identity::signing::{
    EcdsaP256SigningProvider, MlDsaSigningProvider, SigningAlgorithm, SigningProvider,
    SoftwareSigningProvider,
};
use crate::storage::traits::{
    Credential, IdentityRecord, IssuerCredentialKey, P256PublicJwk, Transaction, TxPayload,
    VaultEntry, VaultEntryKind,
};
use crate::tsa::TsaProvider;
use actix_web::{http::Method, test, web, App};
use pqc_crypto_module::slhdsa;
use rows::rows;
use serde_json::{json, Value};
use std::sync::Arc;

const ED25519: SigningAlgorithm = SigningAlgorithm::Ed25519;
const ML_DSA: SigningAlgorithm = SigningAlgorithm::MlDsa65;
const PAIRWISE_SECRET: [u8; 32] = [7; 32];
const TSA_NAME: &str = "did:goya:tsa-binding";
const PID_CONFIGURATION: &str = "eudi_pid_sd_jwt";
const PID_VCT: &str = "urn:eudi:pid:1";
const NOTARIZED_HASH: &str = "abababababababababababababababababababababababababababababababab";
enum Key {
    Provider(Arc<dyn SigningProvider>),
    SlhDsa128f(slhdsa::SlhDsaKeyPair),
}

impl Key {
    fn of(provider: impl SigningProvider + 'static) -> Self {
        Self::Provider(Arc::new(provider))
    }

    fn public_key(&self) -> String {
        match self {
            Self::Provider(provider) => hex::encode(provider.public_key()),
            Self::SlhDsa128f(keys) => hex::encode(keys.public_key.as_bytes()),
        }
    }

    fn did(&self) -> String {
        did_from_pubkey_hex(&self.public_key())
    }

    fn sign(&self, message: &str) -> String {
        match self {
            Self::Provider(provider) => hex::encode(provider.sign(message.as_bytes()).unwrap()),
            Self::SlhDsa128f(keys) => hex::encode(
                slhdsa::sign_message_128f_raw(&keys.private_key, message.as_bytes())
                    .unwrap()
                    .as_bytes(),
            ),
        }
    }

    fn provider(&self) -> Arc<dyn SigningProvider> {
        match self {
            Self::Provider(provider) => provider.clone(),
            Self::SlhDsa128f(_) => panic!("SLH-DSA-SHAKE-128f keys here sign raw messages only"),
        }
    }
}

struct Keys {
    ed: Key,
    attacker_ed: Key,
    ml: Key,
    attacker_ml: Key,
    holder: Key,
    recovery: Key,
    fresh: Key,
    secondary: Key,
    attacker_secondary: Key,
    credential_jwk: P256PublicJwk,
    attacker_credential_jwk: P256PublicJwk,
    spare_jwk: P256PublicJwk,
    credential: Key,
    attacker_credential: Key,
    node: Key,
}

impl Keys {
    fn generate() -> Self {
        let credential = EcdsaP256SigningProvider::generate();
        let attacker_credential = EcdsaP256SigningProvider::generate();
        Self {
            ed: Key::of(SoftwareSigningProvider::generate()),
            attacker_ed: Key::of(SoftwareSigningProvider::generate()),
            ml: Key::of(MlDsaSigningProvider::generate()),
            attacker_ml: Key::of(MlDsaSigningProvider::generate()),
            holder: Key::of(MlDsaSigningProvider::generate()),
            recovery: Key::of(MlDsaSigningProvider::generate()),
            fresh: Key::of(MlDsaSigningProvider::generate()),
            secondary: Key::SlhDsa128f(slhdsa::generate_keypair_128f_raw()),
            attacker_secondary: Key::SlhDsa128f(slhdsa::generate_keypair_128f_raw()),
            credential_jwk: p256_public_jwk(&credential),
            attacker_credential_jwk: p256_public_jwk(&attacker_credential),
            spare_jwk: p256_public_jwk(&EcdsaP256SigningProvider::generate()),
            credential: Key::of(credential),
            attacker_credential: Key::of(attacker_credential),
            node: Key::of(MlDsaSigningProvider::generate()),
        }
    }
}

struct Signer<'a> {
    key: &'a Key,
    is_signing: bool,
}

impl Signer<'_> {
    fn public_key(&self) -> String {
        self.key.public_key()
    }

    fn sign(&self, message: &str) -> String {
        if self.is_signing {
            return self.key.sign(message);
        }
        String::new()
    }

    fn jws(&self, sign: impl FnOnce(&dyn SigningProvider) -> String) -> String {
        let compact = sign(self.key.provider().as_ref());
        if self.is_signing {
            return compact;
        }
        let end = compact.find('~').unwrap_or(compact.len());
        let dot = compact[..end].rfind('.').unwrap();
        format!("{}{}", &compact[..=dot], &compact[end..])
    }
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Owner,
    Foreign,
    Unsigned,
}

struct Row<'a> {
    handler: &'static str,
    role: &'static str,
    request: (Method, String),
    signers: (&'a Key, &'a Key),
    body: Box<dyn Fn(&Signer) -> Value + 'a>,
}

impl Row<'_> {
    fn signer(&self, case: Case) -> Signer<'_> {
        let (owner, foreign) = self.signers;
        Signer {
            key: match case {
                Case::Foreign => foreign,
                Case::Owner | Case::Unsigned => owner,
            },
            is_signing: !matches!(case, Case::Unsigned),
        }
    }
}

fn row<'a>(
    handler: &'static str,
    role: &'static str,
    request: (Method, String),
    signers: (&'a Key, &'a Key),
    body: impl Fn(&Signer) -> Value + 'a,
) -> Row<'a> {
    Row {
        handler,
        role,
        request,
        signers,
        body: Box::new(body),
    }
}

fn post(path: String) -> (Method, String) {
    (Method::POST, format!("/api/v1{path}"))
}

fn vault_entry(entry_id: &str) -> VaultEntry {
    VaultEntry {
        entry_id: entry_id.to_string(),
        kind: VaultEntryKind::Device,
        label: "phone".to_string(),
        sealed_key: "ab".repeat(32),
        added_at: 10,
        revoked_at: None,
    }
}

fn identity(
    key: &Key,
    recovery_commitment: Option<String>,
    vault_entries: Vec<VaultEntry>,
) -> IdentityRecord {
    IdentityRecord {
        did: key.did(),
        public_key: key.public_key(),
        created_at: 10,
        updated_at: 10,
        status: "active".to_string(),
        migrated_from: None,
        signature_algorithm: None,
        civil_anchors: Vec::new(),
        recovery_commitment,
        vault_entries,
        secondary_key: None,
    }
}

fn transaction(
    id: &str,
    (from, to, amount): (&str, &str, u64),
    payload: Option<TxPayload>,
) -> Transaction {
    Transaction {
        id: id.to_string(),
        block_height: 0,
        timestamp: 10,
        input_did: from.to_string(),
        output_recipient: to.to_string(),
        amount,
        state: "confirmed".to_string(),
        fee: 0,
        payload,
    }
}

fn holder_jwk() -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})
}

struct Seeded {
    state: web::Data<AppState>,
    pending: web::Data<PendingIssuanceStore>,
    transaction_id: String,
}

fn seed(keys: &Keys) -> Seeded {
    let mut state = AppState::test_with_block_producer();
    state.signing_provider = Some(keys.node.provider());
    state.tsa_provider = Some(Arc::new(TsaProvider::new(
        keys.node.provider(),
        TSA_NAME.to_string(),
    )));
    state.pairwise_secret = Some(PAIRWISE_SECRET.to_vec());
    state.pin_store = Some(Arc::new(crate::pin::store::MemoryPinStore::new()));
    let store = get_channel_store(&state, "default").unwrap();
    for record in [
        identity(&keys.ed, None, Vec::new()),
        identity(&keys.attacker_ed, None, Vec::new()),
        identity(
            &keys.ml,
            Some(keys.recovery.did()),
            vec![vault_entry("aa01")],
        ),
        identity(&keys.attacker_ml, None, Vec::new()),
        identity(&keys.holder, None, Vec::new()),
    ] {
        store.write_identity(&record).unwrap();
    }
    for (issuer, jwk) in [
        (&keys.ml, &keys.credential_jwk),
        (&keys.attacker_ml, &keys.attacker_credential_jwk),
    ] {
        store
            .write_issuer_credential_key(&IssuerCredentialKey {
                did: issuer.did(),
                jwk: jwk.clone(),
                registered_at: 10,
                public_key: issuer.public_key(),
                signature: String::new(),
            })
            .unwrap();
    }
    let ed = keys.ed.did();
    for tx in [
        transaction("funding", ("genesis", &ed, 100), None),
        transaction(
            "lock-q",
            (&ed, "savings:lock-q", 5),
            Some(TxPayload::SavingsLock {
                unlock_at: 11,
                nonce: 0,
                signature: String::new(),
            }),
        ),
    ] {
        store.write_transaction(&tx).unwrap();
    }
    store
        .write_alias(&serde_json::from_value(json!({"commitment": "cd".repeat(32), "did": ed, "salt": "ab".repeat(16), "encrypted_alias": "x", "registered_at": 10, "status": "active"})).unwrap())
        .unwrap();
    store
        .write_notarization(&serde_json::from_value(json!({"id": "seeded", "content_hash": NOTARIZED_HASH, "signer": keys.ml.did(), "notarized_at": 10, "block_height": 0, "signature": ""})).unwrap())
        .unwrap();
    store
        .write_credential(&Credential {
            id: "credential-seeded".to_string(),
            issuer_did: keys.ml.did(),
            subject_did: ed.clone(),
            cred_type: "IdentityCredential".to_string(),
            issued_at: 10,
            expires_at: 4_000_000_000,
            revoked_at: None,
            claims: Value::Null,
            signature: String::new(),
            status: "active".to_string(),
            claims_commitment: Some("ab".repeat(32)),
            claims_salt: None,
        })
        .unwrap();
    store.write_vault(&ed, &json!({"ciphertext": "x"})).unwrap();
    let pending = PendingIssuanceStore::new();
    let grant = || IssuanceGrant {
        issuer_did: keys.ml.did(),
        configuration_id: PID_CONFIGURATION.to_string(),
    };
    let transaction_id = pending.record(
        &AccessTokenStore::new().issue(grant(), 3600),
        grant(),
        HolderRequest {
            holder_jwk: holder_jwk(),
            wants_post_quantum_twin: false,
        },
    );
    Seeded {
        state: web::Data::new(state),
        pending: web::Data::new(pending),
        transaction_id,
    }
}

#[actix_web::test]
async fn every_signed_route_accepts_its_owner_and_refuses_a_foreign_or_missing_signature() {
    let keys = Keys::generate();
    let mut failures = Vec::new();
    for index in 0..rows(&keys, "").len() {
        for case in [Case::Owner, Case::Foreign, Case::Unsigned] {
            let seeded = seed(&keys);
            let rows = rows(&keys, &seeded.transaction_id);
            let row = &rows[index];
            let app = test::init_service(
                App::new()
                    .app_data(seeded.state.clone())
                    .app_data(seeded.pending.clone())
                    .app_data(web::Data::new(NonceStore::new()))
                    .app_data(web::Data::new(CredentialOfferStore::new()))
                    .app_data(web::Data::new(AccessTokenStore::new()))
                    .configure(crate::api::routes::ApiRoutes::configure),
            )
            .await;
            let (method, path) = &row.request;
            let request = test::TestRequest::default()
                .method(method.clone())
                .uri(path)
                .set_json((row.body)(&row.signer(case)))
                .to_request();
            let response = test::call_service(&app, request).await;
            let status = response.status().as_u16();
            let body: Value =
                serde_json::from_slice(&test::read_body(response).await).unwrap_or(Value::Null);
            let is_success = (200..300).contains(&status);
            let is_valid = body["data"]["valid"] != json!(false);
            let holds = match case {
                Case::Owner => is_success && is_valid,
                Case::Foreign | Case::Unsigned => {
                    (400..500).contains(&status) || (is_success && !is_valid)
                }
            };
            if holds {
                continue;
            }
            let label = format!("{}/{}/{case:?}", row.handler, row.role);
            let excerpt: String = body.to_string().chars().take(300).collect();
            let detail = format!("{method} {path} answered {status} {excerpt}");
            failures.push(format!("{label}: {detail}"));
        }
    }
    assert!(
        failures.is_empty(),
        "signed routes refusing their owner or accepting a foreign or missing signature: {failures:#?}"
    );
}
