use crate::api::errors::{ApiError, ApiResponse, ApiResult};
use crate::api::handlers::channels::get_channel_store;
use crate::api::handlers::identity::{commit_ledger_op, identity_op_error};
use crate::app_state::AppState;
use crate::crypto::quarantine::{self, QuarantineOrder, MAINNET_AUTHORITY_PUBLIC_KEY};
use crate::storage::traits::{BlockStore, TxPayload};
use actix_web::{get, post, web, HttpResponse};

const AUTHORITY: &str = "algorithm-authority";

pub(crate) fn require_live_algorithm(
    store: &dyn BlockStore,
    algorithm: crate::identity::signing::SigningAlgorithm,
) -> Result<(), ApiError> {
    quarantine::require_not_quarantined(store, algorithm).map_err(identity_op_error)
}

#[get("/crypto/algorithms")]
pub async fn algorithm_quarantine_status(state: web::Data<AppState>) -> ApiResult<HttpResponse> {
    let store = get_channel_store(&state, "default")?;
    let current = store
        .read_algorithm_quarantine()
        .map_err(|e| ApiError::StorageError {
            reason: format!("algorithm quarantine state unreadable: {e}"),
        })?;
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "chain_id": quarantine::chain_id(store.as_ref()).map_err(identity_op_error)?,
            "authority_public_key": MAINNET_AUTHORITY_PUBLIC_KEY,
            "authority_algorithm": "SLH-DSA-SHAKE-128f",
            "quarantined": current.quarantined,
            "next_sequence": current.last_sequence() + 1,
            "orders": current.orders,
        }),
        uuid::Uuid::new_v4().to_string(),
    )))
}

#[post("/crypto/algorithm-quarantine")]
pub async fn order_algorithm_quarantine(
    state: web::Data<AppState>,
    body: web::Json<QuarantineOrder>,
) -> ApiResult<HttpResponse> {
    let store = get_channel_store(&state, "default")?;
    let order = body.into_inner();
    quarantine::check_order(store.as_ref(), &order, MAINNET_AUTHORITY_PUBLIC_KEY)
        .map_err(identity_op_error)?;
    commit_ledger_op(
        &state,
        store.as_ref(),
        "default",
        AUTHORITY,
        TxPayload::QuarantineAlgorithm {
            order: order.clone(),
        },
    )
    .await?;
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "sequence": order.sequence,
            "action": order.action,
            "algorithm": order.algorithm,
        }),
        uuid::Uuid::new_v4().to_string(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::quarantine::AlgorithmQuarantine;
    use crate::identity::did::did_from_pubkey_hex;
    use crate::identity::signing::{
        MlDsaSigningProvider, SigningAlgorithm, SigningProvider, SoftwareSigningProvider,
    };
    use crate::storage::traits::{Credential, IdentityRecord};
    use actix_web::{http::Method, test, App};
    use serde_json::{json, Value};
    use std::sync::Arc;

    const ED25519: SigningAlgorithm = SigningAlgorithm::Ed25519;
    const ML_DSA: SigningAlgorithm = SigningAlgorithm::MlDsa65;
    const ES256: SigningAlgorithm = SigningAlgorithm::EcdsaP256;
    const GARBAGE: &str = "00";
    const PROOF_TYPE: &str = "Sha256Commitment";

    struct Keyed {
        did: String,
        public_key: String,
    }

    fn keyed(provider: &dyn SigningProvider) -> Keyed {
        let public_key = hex::encode(provider.public_key());
        Keyed {
            did: did_from_pubkey_hex(&public_key),
            public_key,
        }
    }

    fn record(owner: &Keyed, recovery_commitment: Option<String>) -> IdentityRecord {
        IdentityRecord {
            did: owner.did.clone(),
            public_key: owner.public_key.clone(),
            created_at: 10,
            updated_at: 10,
            status: "active".to_string(),
            migrated_from: None,
            signature_algorithm: None,
            civil_anchors: Vec::new(),
            recovery_commitment,
            vault_entries: Vec::new(),
            secondary_key: None,
        }
    }

    struct Row {
        handler: &'static str,
        method: Method,
        path: String,
        body: Value,
        algorithm: SigningAlgorithm,
    }

    fn row(
        handler: &'static str,
        method: Method,
        path: String,
        algorithm: SigningAlgorithm,
        body: Value,
    ) -> Row {
        Row {
            handler,
            method,
            path,
            body,
            algorithm,
        }
    }

    struct Fixture {
        store: Arc<dyn BlockStore>,
        ed: Keyed,
        ml: Keyed,
        recovery: Keyed,
        holder: Keyed,
        fresh_ml: Keyed,
    }

    impl Fixture {
        fn seed(state: &AppState) -> Self {
            let store = get_channel_store(state, "default").unwrap();
            let ed = keyed(&SoftwareSigningProvider::generate());
            let ml = keyed(&MlDsaSigningProvider::generate());
            let recovery = keyed(&MlDsaSigningProvider::generate());
            let holder = keyed(&MlDsaSigningProvider::generate());
            store.write_identity(&record(&ed, None)).unwrap();
            store.write_identity(&record(&holder, None)).unwrap();
            store
                .write_transaction(&crate::storage::traits::Transaction {
                    id: "lock-q".to_string(),
                    block_height: 0,
                    timestamp: 10,
                    input_did: ed.did.clone(),
                    output_recipient: "savings:lock-q".to_string(),
                    amount: 5,
                    state: "confirmed".to_string(),
                    fee: 0,
                    payload: Some(crate::storage::traits::TxPayload::SavingsLock {
                        unlock_at: 11,
                        nonce: 1,
                    }),
                })
                .unwrap();
            store
                .write_identity(&record(&ml, Some(recovery.did.clone())))
                .unwrap();
            store
                .write_credential(&Credential {
                    id: "credential-under-quarantine".to_string(),
                    issuer_did: ml.did.clone(),
                    subject_did: ed.did.clone(),
                    cred_type: "IdentityCredential".to_string(),
                    issued_at: 10,
                    expires_at: 4_000_000_000,
                    revoked_at: None,
                    claims: Value::Null,
                    signature: GARBAGE.to_string(),
                    status: "active".to_string(),
                    claims_commitment: Some("ab".repeat(32)),
                    claims_salt: None,
                })
                .unwrap();
            Self {
                store,
                ed,
                ml,
                recovery,
                holder,
                fresh_ml: keyed(&MlDsaSigningProvider::generate()),
            }
        }

        fn quarantine(&self, quarantined: Vec<SigningAlgorithm>) {
            self.store
                .write_algorithm_quarantine(&AlgorithmQuarantine {
                    quarantined,
                    orders: Vec::new(),
                })
                .unwrap();
        }

        fn rows(&self, challenge: &str) -> Vec<Row> {
            let (ed, ml) = (&self.ed, &self.ml);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let explicit = |algorithm: SigningAlgorithm, signer: &Keyed, extra: Value| {
                let mut body = json!({
                    "did": signer.did,
                    "public_key": signer.public_key,
                    "signature": GARBAGE,
                    "signature_level": "simple",
                    "signature_algorithm": algorithm,
                    "version": 1,
                });
                body.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                body
            };
            let inference = json!({
                "oracle_id": "oracle-q",
                "model_hash": "aa",
                "model_version": "1",
                "input_hash": "bb",
                "input_uri": null,
                "output": "1",
                "output_hash": "cc",
            });
            let mut proven = inference.clone();
            proven.as_object_mut().unwrap().insert(
                "proof".to_string(),
                json!({"proof_type": PROOF_TYPE, "proof_data": "ab"}),
            );
            vec![
                row(
                    "alias_register",
                    Method::POST,
                    "/api/v1/alias/register".into(),
                    ED25519,
                    explicit(
                        ED25519,
                        ed,
                        json!({"commitment": "cd".repeat(32), "salt": "ef", "encrypted_alias": "x"}),
                    ),
                ),
                row(
                    "alias_revoke",
                    Method::POST,
                    "/api/v1/alias/revoke".into(),
                    ED25519,
                    explicit(ED25519, ed, json!({"commitment": "cd".repeat(32)})),
                ),
                row(
                    "cast_governance_vote",
                    Method::POST,
                    "/api/v1/governance/proposals/1/vote".into(),
                    ED25519,
                    explicit(ED25519, ed, json!({"voter": ed.did, "option": "Yes"})),
                ),
                row(
                    "submit_inference",
                    Method::POST,
                    "/api/v1/inference/submit".into(),
                    ED25519,
                    explicit(ED25519, ed, inference.clone()),
                ),
                row(
                    "submit_proven",
                    Method::POST,
                    "/api/v1/inference/submit-proven".into(),
                    ED25519,
                    explicit(ED25519, ed, proven),
                ),
                row(
                    "challenge_inference",
                    Method::POST,
                    "/api/v1/inference/challenge".into(),
                    ED25519,
                    explicit(
                        ED25519,
                        ed,
                        json!({"claim_id": "claim-q", "challenger_id": "challenger-q", "challenger_output": "2", "challenger_output_hash": "dd"}),
                    ),
                ),
                row(
                    "create_invitation",
                    Method::POST,
                    "/api/v1/governance/invitations".into(),
                    ED25519,
                    explicit(
                        ED25519,
                        ed,
                        json!({"from_did": ed.did, "to_commitment": "cd".repeat(32), "proposal_ids": [1]}),
                    ),
                ),
                row(
                    "respond_invitation",
                    Method::POST,
                    "/api/v1/governance/invitations/respond".into(),
                    ED25519,
                    explicit(
                        ED25519,
                        ed,
                        json!({"invitation_id": "invitation-q", "accepted": true}),
                    ),
                ),
                row(
                    "submit_notarization",
                    Method::POST,
                    "/api/v1/notarize".into(),
                    ML_DSA,
                    explicit(
                        ML_DSA,
                        ml,
                        json!({"content_hash": "ab".repeat(32), "signer": ml.did}),
                    ),
                ),
                row(
                    "transfer_document",
                    Method::POST,
                    format!("/api/v1/notarize/{}/transfer", "ab".repeat(32)),
                    ML_DSA,
                    explicit(ML_DSA, ml, json!({"from_did": ml.did, "to_did": ed.did})),
                ),
                row(
                    "store_write_identity",
                    Method::POST,
                    "/api/v1/store/identities".into(),
                    ML_DSA,
                    json!({"did": self.fresh_ml.did, "public_key": self.fresh_ml.public_key, "created_at": now, "updated_at": now, "status": "active", "signature": GARBAGE}),
                ),
                row(
                    "revoke_identity",
                    Method::POST,
                    format!("/api/v1/identity/{}/revoke", ml.did),
                    ML_DSA,
                    json!({"signature": GARBAGE}),
                ),
                row(
                    "upgrade_identity",
                    Method::POST,
                    format!("/api/v1/identity/{}/upgrade", ml.did),
                    ML_DSA,
                    json!({"secondary_key": {"algorithm": "SLH-DSA-SHAKE-128f", "public_key": "ab".repeat(32)}, "signature": GARBAGE, "secondary_signature": GARBAGE}),
                ),
                row(
                    "rotate_key",
                    Method::POST,
                    format!("/api/v1/identity/{}/rotate", ml.did),
                    ML_DSA,
                    json!({"new_public_key": self.fresh_ml.public_key, "recovery_public_key": self.recovery.public_key, "new_recovery_commitment": ed.did, "recovery_signature": GARBAGE, "new_key_signature": GARBAGE}),
                ),
                row(
                    "auth_verify",
                    Method::POST,
                    "/api/v1/identity/auth/verify".into(),
                    ML_DSA,
                    json!({"did": ml.did, "challenge": challenge, "signature": GARBAGE}),
                ),
                row(
                    "add_vault_entry",
                    Method::POST,
                    format!("/api/v1/identity/{}/vault", ml.did),
                    ML_DSA,
                    json!({"entry_id": "aa01", "kind": "device", "label": "phone", "sealed_key": "ab".repeat(32), "signature": GARBAGE}),
                ),
                row(
                    "revoke_vault_entry",
                    Method::POST,
                    format!("/api/v1/identity/{}/vault/aa01/revoke", ml.did),
                    ML_DSA,
                    json!({"signature": GARBAGE}),
                ),
                row(
                    "commit_recovery_key",
                    Method::POST,
                    format!("/api/v1/identity/{}/recovery", ml.did),
                    ML_DSA,
                    json!({"recovery_commitment": self.fresh_ml.did, "signature": GARBAGE}),
                ),
                row(
                    "bind_civil_anchor",
                    Method::POST,
                    format!("/api/v1/identity/{}/civil-anchor", self.holder.did),
                    ML_DSA,
                    json!({"anchor": "ab".repeat(32), "issuer_did": ml.did, "issuer_signature": GARBAGE, "signature": GARBAGE}),
                ),
                row(
                    "store_write_credential",
                    Method::POST,
                    "/api/v1/store/credentials".into(),
                    ML_DSA,
                    json!({"id": "credential-new", "issuer_did": ml.did, "subject_did": ed.did, "cred_type": "IdentityCredential", "issued_at": now, "expires_at": now + 3600, "revoked_at": null, "signature": GARBAGE, "claims_commitment": "ab".repeat(32), "issuer_public_key": ml.public_key}),
                ),
                row(
                    "store_revoke_credential",
                    Method::POST,
                    "/api/v1/store/credentials/credential-under-quarantine/revoke".into(),
                    ML_DSA,
                    json!({"revoked_at": now, "issuer_public_key": ml.public_key, "signature": GARBAGE}),
                ),
                row(
                    "register_credential_key",
                    Method::POST,
                    format!("/api/v1/issuers/{}/credential-key", ml.did),
                    ES256,
                    json!({"jwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}, "registered_at": now, "public_key": ml.public_key, "signature": GARBAGE}),
                ),
                row(
                    "publish_status_list",
                    Method::PUT,
                    format!("/api/v1/issuers/{}/status-lists/revocations", ml.did),
                    ES256,
                    json!({"status_list_jwt": "a.b.c"}),
                ),
                row(
                    "deliver_issuance",
                    Method::POST,
                    format!("/api/v1/issuers/{}/issuances/transaction-q", ml.did),
                    ES256,
                    json!({"credential": "a.b.c"}),
                ),
                row(
                    "credential_offer_endpoint",
                    Method::POST,
                    "/api/v1/credential_offer".into(),
                    ML_DSA,
                    json!({"issuer_did": ml.did, "issuer_public_key": ml.public_key, "credential_configuration_id": "IdentityCredential_sd_jwt", "issued_at": now, "signature": GARBAGE}),
                ),
                row(
                    "lock_savings",
                    Method::POST,
                    "/api/v1/savings/lock".into(),
                    ED25519,
                    json!({"did": ed.did, "amount": 1, "unlock_at": now + 3600, "nonce": 1, "signature": GARBAGE}),
                ),
                row(
                    "release_savings",
                    Method::POST,
                    "/api/v1/savings/release".into(),
                    ED25519,
                    json!({"did": ed.did, "lock_id": "lock-q", "nonce": 1, "signature": GARBAGE}),
                ),
                row(
                    "create_transaction",
                    Method::POST,
                    "/api/v1/transactions".into(),
                    ED25519,
                    json!({"from": ed.did, "to": ml.did, "amount": 1, "nonce": 1, "data": null, "signature": GARBAGE}),
                ),
                row(
                    "vault_store",
                    Method::POST,
                    "/api/v1/vault/store".into(),
                    ED25519,
                    json!({"did": ed.did, "encrypted_wallet": {"ciphertext": "x"}, "public_key": ed.public_key, "signature": GARBAGE, "version": 1}),
                ),
                row(
                    "sign_contract",
                    Method::POST,
                    "/api/v1/lexchain/contract-q/sign".into(),
                    ML_DSA,
                    json!({"did": ml.did, "signature": GARBAGE, "public_key": ml.public_key}),
                ),
                row(
                    "vault_read",
                    Method::POST,
                    "/api/v1/vault/read".into(),
                    ED25519,
                    json!({"did": ed.did, "challenge": "challenge-q", "public_key": ed.public_key, "signature": GARBAGE}),
                ),
            ]
        }
    }

    macro_rules! send {
        ($app:expr, $row:expr) => {{
            let request = test::TestRequest::default()
                .method($row.method.clone())
                .uri(&$row.path)
                .set_json(&$row.body)
                .to_request();
            actix_web::HttpMessage::extensions_mut(&request).insert(
                crate::api::errors::TlsIdentity {
                    org_id: "quarantine-test".to_string(),
                    role: Some(crate::msp::MspRole::Client),
                },
            );
            let response = test::call_service($app, request).await;
            let status = response.status().as_u16();
            let body: Value =
                serde_json::from_slice(&test::read_body(response).await).unwrap_or(Value::Null);
            let code = body["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let excerpt: String = body.to_string().chars().take(300).collect();
            (status, code, excerpt)
        }};
    }

    #[actix_web::test]
    async fn every_signed_route_refuses_only_its_quarantined_algorithm_and_still_refuses_bad_signatures(
    ) {
        let acl = crate::acl::MemoryAclProvider::new();
        crate::acl::AclProvider::set_acl(&acl, "peer/Propose", "quarantine-test").unwrap();
        let policies = crate::endorsement::policy_store::MemoryPolicyStore::new();
        crate::endorsement::policy_store::PolicyStore::set_policy(
            &policies,
            "quarantine-test",
            &crate::endorsement::policy::EndorsementPolicy::AnyOf(vec![
                "quarantine-test".to_string()
            ]),
        )
        .unwrap();
        let state = web::Data::new(AppState {
            acl_provider: Some(Arc::new(acl)),
            policy_store: Some(Arc::new(policies)),
            ..AppState::test_default()
        });
        let fixture = Fixture::seed(&state);
        let app = test::init_service(
            App::new()
                .app_data(state.clone())
                .app_data(web::Data::new(
                    crate::api::handlers::oid4vci::NonceStore::new(),
                ))
                .app_data(web::Data::new(
                    crate::api::handlers::oid4vci::CredentialOfferStore::new(),
                ))
                .app_data(web::Data::new(
                    crate::api::handlers::oid4vci::AccessTokenStore::new(),
                ))
                .app_data(web::Data::new(
                    crate::api::handlers::oid4vci::PendingIssuanceStore::new(),
                ))
                .configure(crate::api::routes::ApiRoutes::configure),
        )
        .await;

        let mut failures = Vec::new();
        for row_index in 0..fixture.rows("").len() {
            let algorithm = fixture.rows("")[row_index].algorithm;
            let other = if algorithm == ED25519 {
                ML_DSA
            } else {
                ED25519
            };
            for quarantined in [Vec::new(), vec![other], vec![algorithm]] {
                fixture.quarantine(Vec::new());
                let challenge_request = test::TestRequest::post()
                    .uri("/api/v1/identity/auth/challenge")
                    .set_json(json!({"did": fixture.ml.did}))
                    .to_request();
                let challenge: Value = test::call_and_read_body_json(&app, challenge_request).await;
                let rows =
                    fixture.rows(challenge["data"]["challenge"].as_str().unwrap_or_default());
                let row = &rows[row_index];
                fixture.quarantine(quarantined.clone());
                let (status, code, body) = send!(&app, row);
                let is_refused_by_quarantine = status == 422 && code == "ALGORITHM_QUARANTINED";
                if quarantined.contains(&algorithm) && !is_refused_by_quarantine {
                    failures.push(format!(
                        "{} with {algorithm} quarantined answered {status} {body}",
                        row.handler
                    ));
                }
                if !quarantined.contains(&algorithm)
                    && ((200..300).contains(&status) || code == "ALGORITHM_QUARANTINED")
                {
                    failures.push(format!(
                        "{} with {quarantined:?} quarantined accepted a bad signature or blamed quarantine: {status} {body}",
                        row.handler
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }
}
