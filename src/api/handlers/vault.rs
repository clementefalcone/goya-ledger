use crate::api::errors::{ApiError, ApiResponse, ApiResult, ErrorDto};
use crate::api::handlers::channels::{channel_id_from_req, get_channel_store};
use crate::api::handlers::identity::{issue_challenge, take_challenge, CHALLENGE_TTL_SECS};
use crate::api::handlers::versioned::signed_state_message;
use crate::app_state::AppState;
use crate::identity::state_version::{
    lock_state_changes, read_version, record_change, StateChange,
};
use actix_web::{post, web, HttpRequest, HttpResponse};
use serde::Deserialize;

fn emit_vault_audit(state: &AppState, operation: &str, did: &str, trace: &str, req: &HttpRequest) {
    state.audit_store.as_ref().inspect(|store| {
        let entry = crate::audit::AuditEntry {
            timestamp: chrono::Utc::now().to_rfc3339(),
            action: crate::audit::AuditAction::VaultOperation,
            method: req.method().to_string(),
            path: req.path().to_string(),
            org_id: req
                .headers()
                .get("X-Org-Id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
            source_ip: req
                .peer_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_default(),
            status_code: 200,
            trace_id: trace.to_string(),
            duration_ms: 0,
            metadata: Some(serde_json::json!({ "operation": operation, "did": did }).to_string()),
            previous_hash: String::new(),
            entry_hash: String::new(),
        };
        store.append(&entry).ok();
    });
}

fn err_dto(msg: &str) -> ErrorDto {
    ErrorDto {
        code: "VAULT_ERROR".to_string(),
        message: msg.to_string(),
        field: None,
    }
}

#[derive(Deserialize)]
pub struct VaultStoreRequest {
    pub did: String,
    pub encrypted_wallet: serde_json::Value,
    pub public_key: String,
    pub signature: String,
    #[serde(flatten)]
    pub claim: Option<crate::identity::state_version::VersionClaim>,
}

#[derive(Deserialize)]
pub struct VaultChallengeRequest {
    pub did: String,
}

#[derive(Deserialize)]
pub struct VaultReadRequest {
    pub did: String,
    pub challenge: String,
    pub public_key: String,
    pub signature: String,
}

pub fn vault_store_message(did: &str, encrypted_wallet: &serde_json::Value) -> String {
    format!("vault:store:{did}::{encrypted_wallet}")
}

pub fn vault_read_message(did: &str, challenge: &str) -> String {
    format!("goya/vault/read/v1:{did}:{challenge}")
}

fn key_owns_vault_did(
    store: &dyn crate::storage::traits::BlockStore,
    did: &str,
    public_key_hex: &str,
) -> bool {
    let owner_did = did.replacen("did:goya:bio:", "did:goya:", 1);
    crate::identity::operations::key_controls_did(store, &owner_did, public_key_hex)
}

fn storage_error(e: impl std::fmt::Display) -> ApiError {
    ApiError::StorageError {
        reason: e.to_string(),
    }
}

#[post("/vault/store")]
pub async fn vault_store(
    state: web::Data<AppState>,
    body: web::Json<VaultStoreRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace = uuid::Uuid::new_v4().to_string();

    if body.did.is_empty() {
        return Ok(HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error(err_dto("did is required"), 400)));
    }

    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    if !key_owns_vault_did(store.as_ref(), &body.did, &body.public_key) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto(&format!("public_key does not own vault {}", body.did)),
            401,
        )));
    }
    let owner_did = body.did.replacen("did:goya:bio:", "did:goya:", 1);
    let content = body.encrypted_wallet.to_string();
    let legacy_message = vault_store_message(&body.did, &body.encrypted_wallet);
    let change = StateChange {
        resource: "vault",
        action: "store",
        key: &body.did,
        owner_did: &owner_did,
        content: &content,
        legacy_message: &legacy_message,
    };
    let _state_guard = lock_state_changes();
    let message = signed_state_message(store.as_ref(), &change, body.claim.as_ref(), &req)?;
    if !crate::identity::operations::is_signed_by(&body.public_key, &message, &body.signature) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto(&format!(
                "signature over {message:?} does not verify against public_key"
            )),
            401,
        )));
    }

    store
        .write_vault(&body.did, &body.encrypted_wallet)
        .map_err(storage_error)?;
    let version = record_change(store.as_ref(), &change, body.claim.as_ref(), &message)
        .map_err(storage_error)?;

    emit_vault_audit(&state, "store", &body.did, &trace, &req);

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "did": body.did,
            "version": version.version,
            "head_hash": version.head_hash,
        }),
        trace,
    )))
}

#[post("/vault/challenge")]
pub async fn vault_challenge(body: web::Json<VaultChallengeRequest>) -> ApiResult<HttpResponse> {
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "did": body.did,
            "challenge": issue_challenge(&body.did),
            "expires_in_secs": CHALLENGE_TTL_SECS,
        }),
        uuid::Uuid::new_v4().to_string(),
    )))
}

#[post("/vault/read")]
pub async fn vault_read(
    state: web::Data<AppState>,
    body: web::Json<VaultReadRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    let is_fresh = take_challenge(&body.challenge, &body.did);
    let is_owner = key_owns_vault_did(store.as_ref(), &body.did, &body.public_key);
    let message = vault_read_message(&body.did, &body.challenge);
    if !(is_fresh
        && is_owner
        && crate::identity::operations::is_signed_by(&body.public_key, &message, &body.signature))
    {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto(&format!(
                "reading vault {} needs an unused challenge signed by its owner (challenge fresh: {is_fresh}, key owns vault: {is_owner})",
                body.did
            )),
            401,
        )));
    }

    let encrypted_wallet = match store.read_vault(&body.did) {
        Ok(encrypted_wallet) => encrypted_wallet,
        Err(_) => {
            return Ok(HttpResponse::NotFound().json(ApiResponse::<()>::error(
                err_dto(&format!("vault {} not found", body.did)),
                404,
            )))
        }
    };
    let version = read_version(store.as_ref(), "vault", &body.did).map_err(storage_error)?;
    emit_vault_audit(&state, "read", &body.did, &trace, &req);
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "did": body.did,
            "encrypted_wallet": encrypted_wallet,
            "version": version.version,
            "head_hash": version.head_hash,
        }),
        trace,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::identity::signing::{SigningProvider, SoftwareSigningProvider};

    struct Wallet {
        key: SoftwareSigningProvider,
        public_key: String,
        did: String,
    }

    fn new_wallet() -> Wallet {
        let key = SoftwareSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = format!(
            "did:goya:{}",
            crate::identity::operations::wallet_address_of(&public_key).unwrap()
        );
        Wallet {
            key,
            public_key,
            did,
        }
    }

    fn store_body(
        signer: &Wallet,
        did: &str,
        encrypted_wallet: serde_json::Value,
    ) -> serde_json::Value {
        let message = vault_store_message(did, &encrypted_wallet);
        serde_json::json!({
            "did": did,
            "encrypted_wallet": encrypted_wallet,
            "public_key": signer.public_key,
            "signature": hex::encode(signer.key.sign(message.as_bytes()).unwrap()),
        })
    }

    async fn call(
        state: &web::Data<AppState>,
        request: actix_web::test::TestRequest,
    ) -> actix_web::dev::ServiceResponse {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(state.clone()).service(
                web::scope("/api/v1")
                    .service(vault_store)
                    .service(vault_challenge)
                    .service(vault_read),
            ),
        )
        .await;
        actix_web::test::call_service(&app, request.to_request()).await
    }

    async fn store(state: &web::Data<AppState>, body: serde_json::Value) -> u16 {
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/vault/store")
            .set_json(body);
        call(state, request).await.status().as_u16()
    }

    async fn challenge(state: &web::Data<AppState>, did: &str) -> String {
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/vault/challenge")
            .set_json(serde_json::json!({ "did": did }));
        let body: serde_json::Value =
            actix_web::test::read_body_json(call(state, request).await).await;
        body["data"]["challenge"].as_str().unwrap().to_string()
    }

    fn read_body(reader: &Wallet, did: &str, challenge: &str) -> serde_json::Value {
        let message = vault_read_message(did, challenge);
        serde_json::json!({
            "did": did,
            "challenge": challenge,
            "public_key": reader.public_key,
            "signature": hex::encode(reader.key.sign(message.as_bytes()).unwrap()),
        })
    }

    async fn read(
        state: &web::Data<AppState>,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/vault/read")
            .set_json(body);
        let response = call(state, request).await;
        let status = response.status().as_u16();
        (status, actix_web::test::read_body_json(response).await)
    }

    async fn owner_read(state: &web::Data<AppState>, owner: &Wallet) -> serde_json::Value {
        let challenge = challenge(state, &owner.did).await;
        let (status, body) = read(state, read_body(owner, &owner.did, &challenge)).await;
        assert_eq!(status, 200, "{body}");
        body["data"].clone()
    }

    async fn stored_wallet(state: &web::Data<AppState>, owner: &Wallet) -> serde_json::Value {
        owner_read(state, owner).await["encrypted_wallet"].clone()
    }

    fn versioned_body(
        signer: &Wallet,
        encrypted_wallet: serde_json::Value,
        version: u64,
        previous_hash: &str,
    ) -> serde_json::Value {
        let content = encrypted_wallet.to_string();
        let claim = crate::identity::state_version::VersionClaim {
            version,
            previous_hash: previous_hash.to_string(),
        };
        let change = StateChange {
            resource: "vault",
            action: "store",
            key: &signer.did,
            owner_did: &signer.did,
            content: &content,
            legacy_message: "",
        };
        let message = crate::identity::state_version::versioned_message(&change, &claim);
        serde_json::json!({
            "did": signer.did,
            "encrypted_wallet": encrypted_wallet,
            "public_key": signer.public_key,
            "signature": hex::encode(signer.key.sign(message.as_bytes()).unwrap()),
            "version": version,
            "previous_hash": previous_hash,
        })
    }

    async fn stored_head(state: &web::Data<AppState>, owner: &Wallet) -> String {
        owner_read(state, owner).await["head_hash"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[actix_web::test]
    async fn an_old_backup_cannot_be_replayed_once_the_owner_signs_versions() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let first = serde_json::json!({ "nonce": "1" });
        let second = serde_json::json!({ "nonce": "2" });
        let legacy = store_body(&owner, &owner.did, first);
        assert_eq!(store(&state, legacy.clone()).await, 200);
        let head = stored_head(&state, &owner).await;
        let versioned = versioned_body(&owner, second.clone(), 2, &head);
        assert_eq!(store(&state, versioned.clone()).await, 200);
        assert_eq!(store(&state, legacy).await, 409);
        assert_eq!(store(&state, versioned).await, 409);
        assert_eq!(stored_wallet(&state, &owner).await, second);
    }

    #[actix_web::test]
    async fn owner_stores_and_replaces_its_wallet_backup() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let first = serde_json::json!({ "address": "a", "nonce": "1" });
        let second = serde_json::json!({ "address": "a", "nonce": "2" });
        assert_eq!(
            store(&state, store_body(&owner, &owner.did, first)).await,
            200
        );
        assert_eq!(
            store(&state, store_body(&owner, &owner.did, second.clone())).await,
            200
        );
        assert_eq!(stored_wallet(&state, &owner).await, second);
    }

    #[actix_web::test]
    async fn stranger_cannot_overwrite_a_wallet_backup() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let stranger = new_wallet();
        let original = serde_json::json!({ "nonce": "1" });
        assert_eq!(
            store(&state, store_body(&owner, &owner.did, original.clone())).await,
            200
        );
        let hijack = store_body(
            &stranger,
            &owner.did,
            serde_json::json!({ "nonce": "evil" }),
        );
        assert_eq!(store(&state, hijack).await, 401);
        assert_eq!(stored_wallet(&state, &owner).await, original);
    }

    #[actix_web::test]
    async fn signature_covers_the_wallet() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let mut swapped_wallet =
            store_body(&owner, &owner.did, serde_json::json!({ "nonce": "1" }));
        swapped_wallet["encrypted_wallet"] = serde_json::json!({ "nonce": "evil" });
        assert_eq!(store(&state, swapped_wallet).await, 401);
    }

    #[actix_web::test]
    async fn only_the_owner_reads_a_vault_with_an_unused_challenge() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let stranger = new_wallet();
        let wallet = serde_json::json!({ "nonce": "1" });
        assert_eq!(
            store(&state, store_body(&owner, &owner.did, wallet.clone())).await,
            200
        );

        let issued = challenge(&state, &owner.did).await;
        assert_eq!(
            read(&state, read_body(&stranger, &owner.did, &issued))
                .await
                .0,
            401
        );
        assert_eq!(
            read(&state, read_body(&owner, &owner.did, &issued)).await.0,
            401
        );

        let issued = challenge(&state, &owner.did).await;
        let (status, body) = read(&state, read_body(&owner, &owner.did, &issued)).await;
        assert_eq!(
            (status, body["data"]["encrypted_wallet"].clone()),
            (200, wallet)
        );
        assert_eq!(
            read(&state, read_body(&owner, &owner.did, &issued)).await.0,
            401
        );

        let other_did = new_wallet().did;
        let foreign = challenge(&state, &other_did).await;
        assert_eq!(
            read(&state, read_body(&owner, &owner.did, &foreign))
                .await
                .0,
            401
        );
        assert_eq!(
            read(&state, read_body(&owner, &owner.did, "never-issued"))
                .await
                .0,
            401
        );
    }

    #[actix_web::test]
    async fn owner_reading_an_empty_vault_gets_404() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let issued = challenge(&state, &owner.did).await;
        assert_eq!(
            read(&state, read_body(&owner, &owner.did, &issued)).await.0,
            404
        );
    }

    #[actix_web::test]
    async fn unsigned_store_is_rejected() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let body = serde_json::json!({ "did": owner.did, "encrypted_wallet": { "nonce": "1" } });
        assert_eq!(store(&state, body).await, 400);
    }

    #[actix_web::test]
    async fn biometric_backup_belongs_to_the_wallet_key() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let stranger = new_wallet();
        let bio_did = owner.did.replacen("did:goya:", "did:goya:bio:", 1);
        let sealed = serde_json::json!({ "credential_id": "c", "iv": "i", "ct": "x" });
        assert_eq!(
            store(&state, store_body(&stranger, &bio_did, sealed.clone())).await,
            401
        );
        assert_eq!(
            store(&state, store_body(&owner, &bio_did, sealed)).await,
            200
        );
        assert_eq!(
            store(
                &state,
                store_body(&owner, &bio_did, serde_json::Value::Null)
            )
            .await,
            200
        );
    }

    #[actix_web::test]
    async fn canonical_did_backup_needs_the_key_that_derives_it() {
        let state = web::Data::new(AppState::test_default());
        let owner = new_wallet();
        let canonical_did = crate::identity::did::did_from_pubkey_hex(&owner.public_key);
        let wallet = serde_json::json!({ "nonce": "1" });
        assert_eq!(
            store(
                &state,
                store_body(&new_wallet(), &canonical_did, wallet.clone())
            )
            .await,
            401
        );
        assert_eq!(
            store(&state, store_body(&owner, &canonical_did, wallet)).await,
            200
        );
    }
}
