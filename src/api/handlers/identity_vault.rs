use crate::api::errors::{ApiError, ApiResponse, ApiResult};
use crate::api::handlers::channels::{channel_id_from_req, get_channel_store};
use crate::api::handlers::identity::{
    commit_ledger_op, identity_op_error, now_secs, OwnerActionRequest,
};
use crate::app_state::AppState;
use crate::identity::civil_anchor::{check_bind_civil_anchor, BindCivilAnchorRequest};
use crate::identity::operations::Change;
use crate::identity::recovery_commitment::{check_commit_recovery, CommitRecoveryRequest};
use crate::identity::vault_entries::{
    check_add_vault_entry, check_revoke_vault_entry, AddVaultEntryRequest, RevokeVaultEntryRequest,
};
use crate::storage::traits::{TxPayload, VaultEntry, VaultEntryKind};
use actix_web::{post, web, HttpRequest, HttpResponse};

#[derive(Debug, serde::Deserialize)]
pub struct AddVaultEntryBody {
    pub entry_id: String,
    pub kind: VaultEntryKind,
    pub label: String,
    pub sealed_key: String,
    pub signature: String,
    #[serde(default)]
    pub secondary_signature: Option<String>,
}

#[post("/identity/{did}/vault")]
pub async fn add_vault_entry(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<AddVaultEntryBody>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    super::validation::require_post_quantum_owner(store.as_ref(), &did)?;
    if body.kind == VaultEntryKind::Reader {
        super::validation::require_post_quantum_key("sealed_key", &body.sealed_key)?;
    }
    if !body.label.is_empty() {
        return Err(ApiError::ValidationError {
            field: "label".to_string(),
            reason: "a device label would stay in clear on the ledger forever; keep it on the device and send an empty label".to_string(),
        });
    }

    let entry = VaultEntry {
        entry_id: body.entry_id.clone(),
        kind: body.kind,
        label: body.label.clone(),
        sealed_key: body.sealed_key.clone(),
        added_at: now_secs(),
        revoked_at: None,
    };
    let request = AddVaultEntryRequest {
        did: &did,
        entry: &entry,
        owner_signature: &body.signature,
        secondary_signature: body.secondary_signature.as_deref(),
    };
    if check_add_vault_entry(store.as_ref(), &request).map_err(identity_op_error)?
        == Change::AlreadyApplied
    {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "entry_id": entry.entry_id, "status": "already_added" }),
            trace_id,
        )));
    }

    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::AddVaultEntry {
            did: did.clone(),
            entry: entry.clone(),
            secondary_signature: body.secondary_signature.clone(),
            owner_signature: body.signature.clone(),
        },
    )
    .await?;
    Ok(HttpResponse::Created().json(ApiResponse::success(
        serde_json::json!({ "did": did, "entry_id": entry.entry_id, "added_at": entry.added_at }),
        trace_id,
    )))
}

#[post("/identity/{did}/vault/{entry_id}/revoke")]
pub async fn revoke_vault_entry(
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
    body: web::Json<OwnerActionRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let (did, entry_id) = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    super::validation::require_post_quantum_owner(store.as_ref(), &did)?;

    let revoked_at = now_secs();
    let request = RevokeVaultEntryRequest {
        did: &did,
        entry_id: &entry_id,
        revoked_at,
        owner_signature: &body.signature,
        secondary_signature: body.secondary_signature.as_deref(),
    };
    if check_revoke_vault_entry(store.as_ref(), &request).map_err(identity_op_error)?
        == Change::AlreadyApplied
    {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "entry_id": entry_id, "status": "already_revoked" }),
            trace_id,
        )));
    }

    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::RevokeVaultEntry {
            did: did.clone(),
            entry_id: entry_id.clone(),
            revoked_at,
            secondary_signature: body.secondary_signature.clone(),
            owner_signature: body.signature.clone(),
        },
    )
    .await?;
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "did": did, "entry_id": entry_id, "revoked_at": revoked_at }),
        trace_id,
    )))
}

#[derive(Debug, serde::Deserialize)]
pub struct CommitRecoveryBody {
    pub recovery_commitment: String,
    pub signature: String,
    #[serde(default)]
    pub secondary_signature: Option<String>,
}

#[post("/identity/{did}/recovery")]
pub async fn commit_recovery_key(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<CommitRecoveryBody>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    super::validation::require_post_quantum_owner(store.as_ref(), &did)?;

    let request = CommitRecoveryRequest {
        did: &did,
        recovery_commitment: &body.recovery_commitment,
        owner_signature: &body.signature,
        secondary_signature: body.secondary_signature.as_deref(),
    };
    if check_commit_recovery(store.as_ref(), &request).map_err(identity_op_error)?
        == Change::AlreadyApplied
    {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "status": "already_committed" }),
            trace_id,
        )));
    }

    let committed_at = now_secs();
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::CommitRecoveryKey {
            did: did.clone(),
            recovery_commitment: body.recovery_commitment.clone(),
            committed_at,
            secondary_signature: body.secondary_signature.clone(),
            owner_signature: body.signature.clone(),
        },
    )
    .await?;
    Ok(HttpResponse::Created().json(ApiResponse::success(
        serde_json::json!({ "did": did, "committed_at": committed_at }),
        trace_id,
    )))
}

#[derive(Debug, serde::Deserialize)]
pub struct BindCivilAnchorBody {
    pub anchor: String,
    #[serde(default)]
    pub replaces: Option<String>,
    pub issuer_did: String,
    pub issuer_signature: String,
    pub signature: String,
}

#[post("/identity/{did}/civil-anchor")]
pub async fn bind_civil_anchor(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<BindCivilAnchorBody>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    super::validation::require_post_quantum_owner(store.as_ref(), &did)?;

    let request = BindCivilAnchorRequest {
        did: &did,
        issuer_did: &body.issuer_did,
        anchor: &body.anchor,
        replaces: body.replaces.as_deref(),
        issuer_signature: &body.issuer_signature,
        owner_signature: &body.signature,
    };
    if check_bind_civil_anchor(store.as_ref(), &request).map_err(identity_op_error)?
        == Change::AlreadyApplied
    {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "status": "already_bound" }),
            trace_id,
        )));
    }

    let bound_at = now_secs();
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::BindCivilAnchor {
            did: did.clone(),
            anchor: body.anchor.clone(),
            replaces: body.replaces.clone(),
            bound_at,
            issuer_did: body.issuer_did.clone(),
            issuer_signature: body.issuer_signature.clone(),
            owner_signature: body.signature.clone(),
        },
    )
    .await?;
    Ok(HttpResponse::Created().json(ApiResponse::success(
        serde_json::json!({ "did": did, "bound_at": bound_at }),
        trace_id,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::recovery_commitment::commit_recovery_message;
    use crate::identity::signing::{MlDsaSigningProvider, SigningProvider};
    use crate::identity::vault_entries::{add_vault_entry_message, revoke_vault_entry_message};
    use crate::storage::traits::IdentityRecord;

    struct Owner {
        state: web::Data<AppState>,
        key: MlDsaSigningProvider,
        did: String,
    }

    fn sign(key: &MlDsaSigningProvider, message: &str) -> String {
        hex::encode(key.sign(message.as_bytes()).unwrap())
    }

    fn registered_owner() -> Owner {
        let state = web::Data::new(AppState::test_with_block_producer());
        let key = MlDsaSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        get_channel_store(&state, "default")
            .unwrap()
            .write_identity(&IdentityRecord {
                did: did.clone(),
                public_key,
                created_at: 1,
                updated_at: 1,
                status: "active".to_string(),
                migrated_from: None,
                signature_algorithm: Some("MlDsa65".to_string()),
                civil_anchors: Vec::new(),
                recovery_commitment: None,
                secondary_key: None,
                vault_entries: Vec::new(),
            })
            .unwrap();
        Owner { state, key, did }
    }

    fn classical_owner() -> (Owner, crate::identity::signing::SoftwareSigningProvider) {
        let owner = registered_owner();
        let key = crate::identity::signing::SoftwareSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        get_channel_store(&owner.state, "default")
            .unwrap()
            .write_identity(&IdentityRecord {
                did: did.clone(),
                public_key,
                signature_algorithm: Some("Ed25519".to_string()),
                ..get_channel_store(&owner.state, "default")
                    .unwrap()
                    .read_identity(&owner.did)
                    .unwrap()
            })
            .unwrap();
        (Owner { did, ..owner }, key)
    }

    #[actix_web::test]
    async fn classical_identity_cannot_change_its_vault_or_recovery() {
        let (owner, key) = classical_owner();
        let entry = phone_copy();
        let signature = hex::encode(
            key.sign(add_vault_entry_message(&owner.did, &entry).as_bytes())
                .unwrap(),
        );
        let uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(post(&owner, &uri, add_body(&entry, signature)).await, 400);
        let attacker_recovery = crate::identity::did::did_from_pubkey_hex(&hex::encode(
            MlDsaSigningProvider::generate().public_key(),
        ));
        let message = commit_recovery_message(&owner.did, &attacker_recovery);
        let body = serde_json::json!({
            "recovery_commitment": attacker_recovery,
            "signature": hex::encode(key.sign(message.as_bytes()).unwrap()),
        });
        let uri = format!("/api/v1/identity/{}/recovery", owner.did);
        assert_eq!(post(&owner, &uri, body).await, 400);
        let record = get_channel_store(&owner.state, "default")
            .unwrap()
            .read_identity(&owner.did)
            .unwrap();
        assert!(record.vault_entries.is_empty() && record.recovery_commitment.is_none());
    }

    fn phone_copy() -> VaultEntry {
        VaultEntry {
            entry_id: "0378ffe5".to_string(),
            kind: VaultEntryKind::Device,
            label: String::new(),
            sealed_key: r#"{"kdf":"hkdf","ciphertext":"aa"}"#.to_string(),
            added_at: 0,
            revoked_at: None,
        }
    }

    async fn post(owner: &Owner, uri: &str, body: serde_json::Value) -> u16 {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(owner.state.clone()).service(
                web::scope("/api/v1")
                    .service(add_vault_entry)
                    .service(revoke_vault_entry)
                    .service(commit_recovery_key)
                    .service(bind_civil_anchor),
            ),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri(uri)
            .set_json(body)
            .to_request();
        actix_web::test::call_service(&app, request)
            .await
            .status()
            .as_u16()
    }

    fn add_body(entry: &VaultEntry, signature: String) -> serde_json::Value {
        serde_json::json!({
            "entry_id": entry.entry_id,
            "kind": "device",
            "label": entry.label,
            "sealed_key": entry.sealed_key,
            "signature": signature,
        })
    }

    fn stored_entries(owner: &Owner) -> Vec<VaultEntry> {
        get_channel_store(&owner.state, "default")
            .unwrap()
            .read_identity(&owner.did)
            .unwrap()
            .vault_entries
    }

    #[actix_web::test]
    async fn owner_stores_a_device_copy_over_http() {
        let owner = registered_owner();
        let entry = phone_copy();
        let signature = sign(&owner.key, &add_vault_entry_message(&owner.did, &entry));
        let uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(
            post(&owner, &uri, add_body(&entry, signature.clone())).await,
            201
        );
        assert_eq!(post(&owner, &uri, add_body(&entry, signature)).await, 200);
        assert_eq!(stored_entries(&owner).len(), 1);
    }

    #[actix_web::test]
    async fn a_device_label_never_reaches_the_ledger() {
        let owner = registered_owner();
        let labeled = VaultEntry {
            label: "iPhone · Safari".to_string(),
            ..phone_copy()
        };
        let signature = sign(&owner.key, &add_vault_entry_message(&owner.did, &labeled));
        let uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(post(&owner, &uri, add_body(&labeled, signature)).await, 400);
        assert!(stored_entries(&owner).is_empty());
    }

    #[actix_web::test]
    async fn stranger_cannot_store_a_copy_over_http() {
        let owner = registered_owner();
        let stranger = MlDsaSigningProvider::generate();
        let entry = phone_copy();
        let signature = sign(&stranger, &add_vault_entry_message(&owner.did, &entry));
        let uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(post(&owner, &uri, add_body(&entry, signature)).await, 401);
        assert!(stored_entries(&owner).is_empty());
    }

    #[actix_web::test]
    async fn owner_revokes_a_device_copy_over_http() {
        let owner = registered_owner();
        let entry = phone_copy();
        let add_signature = sign(&owner.key, &add_vault_entry_message(&owner.did, &entry));
        let vault_uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(
            post(&owner, &vault_uri, add_body(&entry, add_signature)).await,
            201
        );

        let revoke_uri = format!("/api/v1/identity/{}/vault/0378ffe5/revoke", owner.did);
        let revoke_signature = sign(
            &owner.key,
            &revoke_vault_entry_message(&owner.did, "0378ffe5"),
        );
        let body = serde_json::json!({ "signature": revoke_signature });
        assert_eq!(post(&owner, &revoke_uri, body).await, 200);
        assert!(stored_entries(&owner)[0].revoked_at.is_some());
    }

    #[actix_web::test]
    async fn unknown_kind_is_rejected_over_http() {
        let owner = registered_owner();
        let mut body = add_body(&phone_copy(), "00".to_string());
        body["kind"] = serde_json::json!("laptop");
        let uri = format!("/api/v1/identity/{}/vault", owner.did);
        assert_eq!(post(&owner, &uri, body).await, 400);
    }
    #[actix_web::test]
    async fn legacy_identity_commits_its_recovery_key_once_over_http() {
        let owner = registered_owner();
        let first = crate::identity::did::did_from_pubkey_hex(&hex::encode(
            MlDsaSigningProvider::generate().public_key(),
        ));
        let second = crate::identity::did::did_from_pubkey_hex(&hex::encode(
            MlDsaSigningProvider::generate().public_key(),
        ));
        let uri = format!("/api/v1/identity/{}/recovery", owner.did);
        let body = |commitment: &str| {
            serde_json::json!({
                "recovery_commitment": commitment,
                "signature": sign(&owner.key, &commit_recovery_message(&owner.did, commitment)),
            })
        };
        assert_eq!(post(&owner, &uri, body(&first)).await, 201);
        assert_eq!(post(&owner, &uri, body(&first)).await, 200);
        assert_eq!(post(&owner, &uri, body(&second)).await, 409);
    }

    #[actix_web::test]
    async fn stranger_cannot_commit_a_recovery_key_over_http() {
        let owner = registered_owner();
        let stranger = MlDsaSigningProvider::generate();
        let stranger_did =
            crate::identity::did::did_from_pubkey_hex(&hex::encode(stranger.public_key()));
        let uri = format!("/api/v1/identity/{}/recovery", owner.did);
        let body = serde_json::json!({
            "recovery_commitment": stranger_did,
            "signature": sign(&stranger, &commit_recovery_message(&owner.did, &stranger_did)),
        });
        assert_eq!(post(&owner, &uri, body).await, 401);
    }

    fn register_issuer(owner: &Owner) -> (MlDsaSigningProvider, String) {
        let key = MlDsaSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        get_channel_store(&owner.state, "default")
            .unwrap()
            .write_identity(&IdentityRecord {
                did: did.clone(),
                public_key,
                created_at: 1,
                updated_at: 1,
                status: "active".to_string(),
                migrated_from: None,
                signature_algorithm: Some("MlDsa65".to_string()),
                civil_anchors: Vec::new(),
                recovery_commitment: None,
                secondary_key: None,
                vault_entries: Vec::new(),
            })
            .unwrap();
        (key, did)
    }

    fn bind_body(
        owner: &Owner,
        anchor: &str,
        issuer: &(MlDsaSigningProvider, String),
    ) -> serde_json::Value {
        let (issuer_key, issuer_did) = issuer;
        let message = crate::identity::civil_anchor::bind_civil_anchor_message(
            issuer_did, &owner.did, anchor, None,
        );
        serde_json::json!({
            "anchor": anchor,
            "issuer_did": issuer_did,
            "issuer_signature": sign(issuer_key, &message),
            "signature": sign(&owner.key, &message),
        })
    }

    #[actix_web::test]
    async fn issuer_binds_a_document_once_over_http() {
        let owner = registered_owner();
        let issuer = register_issuer(&owner);
        let anchor = "ab".repeat(32);
        let uri = format!("/api/v1/identity/{}/civil-anchor", owner.did);
        let body = bind_body(&owner, &anchor, &issuer);
        assert_eq!(post(&owner, &uri, body.clone()).await, 201);
        assert_eq!(post(&owner, &uri, body).await, 200);
        let resolved = get_channel_store(&owner.state, "default")
            .unwrap()
            .resolve_by_civil_anchor(&crate::identity::civil_anchor::anchor_key(
                &issuer.1, &anchor,
            ))
            .unwrap();
        assert_eq!(resolved, owner.did);
    }

    #[actix_web::test]
    async fn unregistered_issuer_cannot_bind_over_http() {
        let owner = registered_owner();
        let anchor = "cd".repeat(32);
        let uri = format!("/api/v1/identity/{}/civil-anchor", owner.did);
        let key = MlDsaSigningProvider::generate();
        let did = crate::identity::did::did_from_pubkey_hex(&hex::encode(key.public_key()));
        assert_eq!(
            post(&owner, &uri, bind_body(&owner, &anchor, &(key, did))).await,
            404
        );
    }
}
