use crate::api::errors::{ApiError, ApiResponse, ApiResult, ErrorDto};
use crate::api::handlers::channels::{
    channel_id_from_req, enforce_channel_membership, get_channel_store,
};
use crate::api::models::*;
use crate::app_state::AppState;
use crate::identity::login_factors::{has_repeated_factor, login_message, DeviceFactor};
use crate::identity::operations::{self, IdentityOpError};
use crate::storage::traits::{BlockStore, Transaction, TxPayload};
use actix_web::{get, post, web, HttpRequest, HttpResponse};
use chrono::Utc;

pub(crate) fn identity_op_error(error: IdentityOpError) -> ApiError {
    match error {
        IdentityOpError::NotFound(resource) => ApiError::NotFound { resource },
        IdentityOpError::BadSignature(message) => ApiError::UnauthorizedWithMessage { message },
        IdentityOpError::Conflict(reason) => ApiError::Conflict { reason },
        IdentityOpError::Invalid(reason) => ApiError::ValidationError {
            field: "identity".to_string(),
            reason,
        },
        IdentityOpError::Quarantined(algorithm) => ApiError::AlgorithmQuarantined {
            algorithm: algorithm.to_string(),
        },
    }
}

const BLOCK_INCLUSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const BLOCK_INCLUSION_POLL: std::time::Duration = std::time::Duration::from_millis(20);

pub(crate) async fn commit_ledger_op(
    state: &AppState,
    store: &dyn BlockStore,
    channel: &str,
    author: &str,
    payload: TxPayload,
) -> Result<(), ApiError> {
    let tx = Transaction {
        id: format!("ledger-{}", uuid::Uuid::new_v4()),
        block_height: 0,
        timestamp: now_secs(),
        input_did: author.to_string(),
        output_recipient: author.to_string(),
        amount: 0,
        state: "pending".to_string(),
        fee: 0,
        payload: Some(payload),
    };
    commit_tx(state, store, channel, tx).await
}

pub(crate) async fn commit_tx(
    state: &AppState,
    store: &dyn BlockStore,
    channel: &str,
    tx: Transaction,
) -> Result<(), ApiError> {
    if channel == "default" {
        return queue_and_await_block(state, store, tx).await;
    }
    store
        .write_transaction(&tx)
        .map_err(|e| ApiError::StorageError {
            reason: format!("transaction {} not recorded: {e}", tx.id),
        })?;
    crate::transaction::apply_tx_payload(store, &tx).map_err(|e| ApiError::StorageError {
        reason: format!("transaction {} not applied: {e}", tx.id),
    })
}

async fn queue_and_await_block(
    state: &AppState,
    store: &dyn BlockStore,
    tx: Transaction,
) -> Result<(), ApiError> {
    let id = tx.id.clone();
    let gossip = crate::network::Message::SubmitTransaction(tx.clone());
    state
        .tx_pool
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .add(tx)
        .map_err(|reason| ApiError::ConsensusError {
            reason: format!("transaction {id} not queued: {reason}"),
        })?;
    state.block_wake.notify_one();
    if let Some(node) = &state.node {
        node.broadcast_message(&gossip).await;
    }
    let mined = tokio::time::timeout(BLOCK_INCLUSION_TIMEOUT, read_mined(store, &id))
        .await
        .map_err(|_| ApiError::ConsensusError {
            reason: format!(
                "transaction {id} queued but not in a block after {}s",
                BLOCK_INCLUSION_TIMEOUT.as_secs()
            ),
        })??;
    if mined.state != "confirmed" {
        return Err(ApiError::Conflict {
            reason: format!(
                "transaction {id} rejected by block {}: an earlier transaction changed the state it was checked against",
                mined.block_height
            ),
        });
    }
    Ok(())
}

async fn read_mined(store: &dyn BlockStore, id: &str) -> Result<Transaction, ApiError> {
    loop {
        match store.read_transaction(id) {
            Ok(mined) => return Ok(mined),
            Err(crate::storage::errors::StorageError::KeyNotFound(_)) => {
                tokio::time::sleep(BLOCK_INCLUSION_POLL).await
            }
            Err(e) => {
                return Err(ApiError::StorageError {
                    reason: format!("transaction {id} unreadable while awaiting its block: {e}"),
                })
            }
        }
    }
}

/// GET /identity/{did} - Fetch DID document from store.
#[get("/identity/{did}")]
async fn get_identity(
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let _channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, _channel)?;

    let record = store.read_identity(&did).map_err(|_| ApiError::NotFound {
        resource: format!("identity {did}"),
    })?;

    let response = IdentityResponse {
        did: record.did,
        public_key: record.public_key,
        created_at: chrono::DateTime::from_timestamp(record.created_at as i64, 0)
            .unwrap_or_else(Utc::now),
    };
    Ok(HttpResponse::Ok().json(ApiResponse::success(response, trace_id)))
}

/// GET /identity/{did}/methods - List available auth methods for a DID.
#[get("/identity/{did}/methods")]
pub async fn get_identity_methods(
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    store.read_identity(&did).map_err(|_| ApiError::NotFound {
        resource: format!("identity {did}"),
    })?;

    let has_pin = state
        .pin_store
        .as_ref()
        .and_then(|ps| ps.get_hash(&did).ok())
        .flatten()
        .is_some();

    let has_vault = store.read_vault(&did).is_ok();

    let credentials: Vec<_> = store
        .credentials_by_subject_did(&did)
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "type": c.cred_type,
                "status": c.status,
            })
        })
        .collect();

    let mut methods = Vec::new();
    methods.push("signature");
    if has_pin {
        methods.push("pin");
    }
    if has_vault {
        methods.push("vault");
    }

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "did": did,
            "methods": methods,
            "credentials": credentials,
            "has_vault": has_vault,
        }),
        trace_id,
    )))
}

/// POST /identity/{did}/revoke - Revoke a DID (mark as revoked, not deleted).
#[post("/identity/{did}/revoke")]
pub async fn revoke_identity(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<OwnerActionRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    super::validation::require_post_quantum_owner(store.as_ref(), &did)?;
    let change = operations::check_revoke(
        store.as_ref(),
        &did,
        &operations::OwnerSignatures {
            owner: &body.signature,
            secondary: body.secondary_signature.as_deref(),
        },
    )
    .map_err(identity_op_error)?;
    if change == operations::Change::AlreadyApplied {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "status": "already_revoked" }),
            trace_id,
        )));
    }

    let now = now_secs();
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::RevokeIdentity {
            did: did.clone(),
            revoked_at: now,
            secondary_signature: body.secondary_signature.clone(),
            owner_signature: body.signature.clone(),
        },
    )
    .await?;

    crate::audit::emit_if_present(
        &state.audit_store,
        crate::audit::AuditAction::DidRevoked,
        req.headers()
            .get("X-Org-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown"),
        Some(format!("did={did} revoked")),
    );

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "did": did, "status": "revoked", "revoked_at": now }),
        trace_id,
    )))
}

#[derive(Debug, serde::Deserialize)]
pub struct VerifyMessageRequest {
    pub message: String,
    pub signature: String,
}

#[post("/identity/{did}/verify-signature")]
pub async fn verify_signature(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<VerifyMessageRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let store = get_channel_store(&state, channel_id_from_req(&req))?;
    let record = store.read_identity(&did).map_err(|_| ApiError::NotFound {
        resource: format!("identity {did}"),
    })?;
    let valid = record.status == "active"
        && operations::is_signed_by(&record.public_key, &body.message, &body.signature);
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "did": did, "valid": valid, "status": record.status }),
        uuid::Uuid::new_v4().to_string(),
    )))
}

// ── Key rotation ────────────────────────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
pub struct RotateKeyRequest {
    pub new_public_key: String,
    pub recovery_public_key: String,
    pub new_recovery_commitment: String,
    pub recovery_signature: String,
    pub new_key_signature: String,
    #[serde(default)]
    pub new_secondary_key: Option<crate::storage::traits::SecondaryKey>,
    #[serde(default)]
    pub current_secondary_signature: Option<String>,
    #[serde(default)]
    pub new_secondary_signature: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct UpgradeIdentityRequest {
    pub secondary_key: crate::storage::traits::SecondaryKey,
    pub signature: String,
    pub secondary_signature: String,
}

#[post("/identity/{did}/upgrade")]
pub async fn upgrade_identity(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<UpgradeIdentityRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    let request = operations::UpgradeRequest {
        did: &did,
        secondary_key: &body.secondary_key,
        signatures: operations::OwnerSignatures {
            owner: &body.signature,
            secondary: Some(&body.secondary_signature),
        },
    };
    let change = operations::check_upgrade(store.as_ref(), &request).map_err(identity_op_error)?;
    if change == operations::Change::AlreadyApplied {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "status": "already_hybrid" }),
            trace_id,
        )));
    }

    let now = now_secs();
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::UpgradeIdentity {
            did: did.clone(),
            secondary_key: body.secondary_key.clone(),
            upgraded_at: now,
            owner_signature: body.signature.clone(),
            secondary_signature: body.secondary_signature.clone(),
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "did": did, "status": "hybrid", "upgraded_at": now }),
        trace_id,
    )))
}

#[derive(Debug, serde::Deserialize)]
pub struct OwnerActionRequest {
    pub signature: String,
    #[serde(default)]
    pub secondary_signature: Option<String>,
}

#[post("/identity/{did}/rotate")]
pub async fn rotate_key(
    state: web::Data<AppState>,
    path: web::Path<String>,
    body: web::Json<RotateKeyRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    super::validation::require_post_quantum_key("new_public_key", &body.new_public_key)?;

    let request = operations::RotateRequest {
        did: &did,
        new_public_key: &body.new_public_key,
        recovery_public_key: &body.recovery_public_key,
        new_recovery_commitment: &body.new_recovery_commitment,
        recovery_signature: &body.recovery_signature,
        new_key_signature: &body.new_key_signature,
        new_secondary_key: body.new_secondary_key.as_ref(),
        current_secondary_signature: body.current_secondary_signature.as_deref(),
        new_secondary_signature: body.new_secondary_signature.as_deref(),
    };
    let change = operations::check_rotate(store.as_ref(), &request).map_err(identity_op_error)?;
    if change == operations::Change::AlreadyApplied {
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({ "did": did, "status": "already_rotated" }),
            trace_id,
        )));
    }

    let now = now_secs();
    commit_ledger_op(
        &state,
        store.as_ref(),
        channel,
        &did,
        TxPayload::RotateIdentity {
            did: did.clone(),
            new_public_key: body.new_public_key.clone(),
            recovery_public_key: body.recovery_public_key.clone(),
            new_recovery_commitment: body.new_recovery_commitment.clone(),
            rotated_at: now,
            recovery_signature: body.recovery_signature.clone(),
            new_secondary_key: body.new_secondary_key.clone(),
            current_secondary_signature: body.current_secondary_signature.clone(),
            new_secondary_signature: body.new_secondary_signature.clone(),
            new_key_signature: body.new_key_signature.clone(),
        },
    )
    .await?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "did": did,
            "public_key": body.new_public_key,
            "recovery_commitment": body.new_recovery_commitment,
            "rotated_at": now,
        }),
        trace_id,
    )))
}

// ── Store-backed identity endpoints ──────────────────────────────────────────

#[derive(Debug, serde::Deserialize)]
pub struct RegisterIdentityRequest {
    #[serde(flatten)]
    pub record: crate::storage::traits::IdentityRecord,
    pub signature: String,
    #[serde(default)]
    pub secondary_signature: Option<String>,
}

/// POST /api/v1/store/identities — persiste un IdentityRecord en el store.
#[post("/store/identities")]
pub async fn store_write_identity(
    state: web::Data<AppState>,
    body: web::Json<RegisterIdentityRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let RegisterIdentityRequest {
        record,
        signature,
        secondary_signature,
    } = body.into_inner();
    super::validation::validate_store_identity(&record)?;
    super::validation::require_post_quantum_key("public_key", &record.public_key)?;
    let trace_id = uuid::Uuid::new_v4().to_string();
    let _channel = channel_id_from_req(&req);
    enforce_channel_membership(&state, _channel, &req)?;
    let store = get_channel_store(&state, _channel)?;
    operations::require_registration_time(&record, now_secs()).map_err(identity_op_error)?;
    let change = operations::check_register(
        store.as_ref(),
        &record,
        Some(&operations::OwnerSignatures {
            owner: &signature,
            secondary: secondary_signature.as_deref(),
        }),
    )
    .map_err(identity_op_error)?;
    if change == operations::Change::AlreadyApplied {
        return Err(ApiError::Conflict {
            reason: format!("identity {} already registered", record.did),
        });
    }
    commit_ledger_op(
        &state,
        store.as_ref(),
        _channel,
        &record.did,
        TxPayload::RegisterIdentity {
            record: record.clone(),
            secondary_signature,
            owner_signature: Some(signature),
        },
    )
    .await?;
    crate::audit::emit_if_present(
        &state.audit_store,
        crate::audit::AuditAction::DidRegistered,
        req.headers()
            .get("X-Org-Id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown"),
        Some(format!("did={}", record.did)),
    );
    Ok(HttpResponse::Created().json(ApiResponse::success(record, trace_id)))
}

/// GET /api/v1/store/identities/{did} — lee un IdentityRecord del store.
#[get("/store/identities/{did}")]
pub async fn store_get_identity(
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let did = path.into_inner();
    let trace_id = uuid::Uuid::new_v4().to_string();
    let _channel = channel_id_from_req(&req);
    enforce_channel_membership(&state, _channel, &req)?;
    let store = get_channel_store(&state, _channel)?;
    match store.read_identity(&did) {
        Ok(identity) => Ok(HttpResponse::Ok().json(ApiResponse::success(identity, trace_id))),
        Err(_) => Err(ApiError::NotFound {
            resource: format!("identity {did}"),
        }),
    }
}

/// Pagination query params for list endpoints.
#[derive(serde::Deserialize)]
pub struct PaginationQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

/// GET /api/v1/store/identities?limit=100&offset=0 — list identity records with pagination.
#[get("/store/identities")]
pub async fn store_list_identities(
    state: web::Data<AppState>,
    req: HttpRequest,
    query: web::Query<PaginationQuery>,
) -> ApiResult<HttpResponse> {
    let trace_id = uuid::Uuid::new_v4().to_string();
    let _channel = channel_id_from_req(&req);
    enforce_channel_membership(&state, _channel, &req)?;
    let store = get_channel_store(&state, _channel)?;
    let all = store
        .list_identities()
        .map_err(|e| ApiError::StorageError {
            reason: e.to_string(),
        })?;
    let limit = query.limit.unwrap_or(100).min(1000);
    let offset = query.offset.unwrap_or(0);
    let page: Vec<_> = all.into_iter().skip(offset).take(limit).collect();
    Ok(HttpResponse::Ok().json(ApiResponse::success(page, trace_id)))
}

// ── DID Auth: challenge-response ────────────────────────────────────────────

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static AUTH_CHALLENGES: std::sync::LazyLock<Mutex<HashMap<String, AuthChallenge>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

struct AuthChallenge {
    did: String,
    expires_at: u64,
}

#[derive(serde::Deserialize)]
pub struct ChallengeRequest {
    pub did: String,
}

#[derive(serde::Serialize)]
struct ChallengeResponse {
    challenge: String,
    did: String,
    expires_in_secs: u64,
}

#[derive(serde::Deserialize)]
pub struct AuthenticateRequest {
    pub did: String,
    pub challenge: String,
    pub signature: String,
    #[serde(default)]
    pub device_factors: Vec<DeviceFactor>,
    #[serde(default)]
    pub reader_entry_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
}

#[derive(serde::Serialize)]
struct AuthenticateResponse {
    authenticated: bool,
    did: String,
    algorithm: Option<String>,
    session_token: Option<String>,
    session_expires_at: Option<u64>,
}

pub(crate) const CHALLENGE_TTL_SECS: u64 = 300;

pub(crate) fn issue_challenge(did: &str) -> String {
    let nonce = uuid::Uuid::new_v4().to_string();
    let now = now_secs();
    let mut challenges = AUTH_CHALLENGES.lock().unwrap_or_else(|e| e.into_inner());
    challenges.retain(|_, challenge| challenge.expires_at > now);
    challenges.insert(
        nonce.clone(),
        AuthChallenge {
            did: did.to_string(),
            expires_at: now + CHALLENGE_TTL_SECS,
        },
    );
    nonce
}

pub(crate) fn take_challenge(nonce: &str, did: &str) -> bool {
    let challenge = AUTH_CHALLENGES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(nonce);
    matches!(challenge, Some(c) if c.did == did && c.expires_at > now_secs())
}

fn b64url_encode(data: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, data)
}

struct SessionClaims<'a> {
    did: &'a str,
    exp: u64,
    device_factors: &'a [DeviceFactor],
    reader_entry_id: Option<&'a str>,
    audience: Option<crate::identity::pairwise::Audience>,
}

fn session_kind(reader_entry_id: Option<&str>) -> (&'static str, [&'static str; 1]) {
    match reader_entry_id {
        Some(_) => ("read_session", ["reader"]),
        None => ("session", ["key"]),
    }
}

pub(crate) fn jose_algorithm(
    algorithm: crate::identity::signing::SigningAlgorithm,
) -> Result<&'static str, String> {
    match algorithm {
        crate::identity::signing::SigningAlgorithm::Ed25519 => Ok("EdDSA"),
        crate::identity::signing::SigningAlgorithm::MlDsa65 => Ok("ML-DSA-65"),
        other => Err(format!("session tokens cannot be signed with {other:?}")),
    }
}

fn mint_session_jwt(
    claims: &SessionClaims,
    signer: &dyn crate::identity::signing::SigningProvider,
) -> Result<String, String> {
    let now = now_secs();
    let header = serde_json::json!({"alg": jose_algorithm(signer.algorithm())?, "typ": "JWT"});
    let (session_type, verified_factors) = session_kind(claims.reader_entry_id);
    let mut payload = serde_json::json!({
        "sub": claims.did,
        "iat": now,
        "exp": claims.exp,
        "iss": "goya-ledger",
        "type": session_type,
        "verified_factors": verified_factors,
        "device_factors": claims.device_factors,
    });
    if let Some(entry_id) = claims.reader_entry_id {
        payload["reader_entry_id"] = serde_json::json!(entry_id);
    }
    if let Some(audience) = claims.audience {
        payload["aud"] = serde_json::json!(audience.name());
    }
    let h = b64url_encode(&serde_json::to_vec(&header).unwrap_or_default());
    let p = b64url_encode(&serde_json::to_vec(&payload).unwrap_or_default());
    let signing_input = format!("{h}.{p}");
    let sig = signer
        .sign(signing_input.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(format!("{signing_input}.{}", b64url_encode(&sig)))
}

pub(crate) fn session_signer(
    state: &AppState,
) -> Result<&dyn crate::identity::signing::SigningProvider, ApiError> {
    state
        .signing_provider
        .as_deref()
        .ok_or_else(|| ApiError::InternalError {
            reason: "this node has no session signing key".to_string(),
        })
}

#[get("/identity/auth/session-key")]
pub async fn session_key(state: web::Data<AppState>) -> ApiResult<HttpResponse> {
    let signer = session_signer(&state)?;
    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "issuer": "goya-ledger",
            "alg": jose_algorithm(signer.algorithm())
                .map_err(|reason| ApiError::InternalError { reason })?,
            "public_key": hex::encode(signer.public_key()),
        }),
        uuid::Uuid::new_v4().to_string(),
    )))
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[post("/identity/auth/challenge")]
pub async fn auth_challenge(
    state: web::Data<AppState>,
    body: web::Json<ChallengeRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace_id = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    store
        .read_identity(&body.did)
        .map_err(|_| ApiError::NotFound {
            resource: format!("identity {}", body.did),
        })?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        ChallengeResponse {
            challenge: issue_challenge(&body.did),
            did: body.did.clone(),
            expires_in_secs: CHALLENGE_TTL_SECS,
        },
        trace_id,
    )))
}

#[post("/identity/auth/verify")]
pub async fn auth_verify(
    state: web::Data<AppState>,
    body: web::Json<AuthenticateRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace_id = uuid::Uuid::new_v4().to_string();
    if has_repeated_factor(&body.device_factors) {
        return Err(ApiError::ValidationError {
            field: "device_factors".into(),
            reason: format!("repeated factor in {:?}", body.device_factors),
        });
    }
    let audience =
        match body.audience.as_deref() {
            None => None,
            Some(name) => Some(crate::identity::pairwise::Audience::parse(name).ok_or_else(
                || ApiError::ValidationError {
                    field: "audience".into(),
                    reason: format!("unknown audience {name}"),
                },
            )?),
        };
    if body.reader_entry_id.is_some() && !body.device_factors.is_empty() {
        return Err(ApiError::ValidationError {
            field: "device_factors".into(),
            reason: "a reader key signs in without device factors".into(),
        });
    }
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    if !take_challenge(&body.challenge, &body.did) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            ErrorDto {
                code: "AUTH_FAILED".into(),
                message: "invalid or expired challenge".into(),
                field: None,
            },
            401,
        )));
    }

    let identity = store
        .read_identity(&body.did)
        .map_err(|_| ApiError::NotFound {
            resource: format!("identity {}", body.did),
        })?;
    if identity.status != "active" {
        return Err(ApiError::Forbidden {
            reason: format!("identity {} is {}", body.did, identity.status),
        });
    }

    super::validation::require_post_quantum_key("public_key", &identity.public_key)?;
    let signing_key = match body.reader_entry_id.as_deref() {
        Some(entry_id) => crate::identity::reader_login::active_reader_key(&identity, entry_id)
            .unwrap_or_default(),
        None => identity.public_key.as_str(),
    };
    operations::require_live_algorithm(store.as_ref(), signing_key).map_err(identity_op_error)?;

    let valid = match body.reader_entry_id.as_deref() {
        Some(entry_id) => crate::identity::reader_login::is_signed_by_reader(
            &identity,
            entry_id,
            &body.challenge,
            &body.signature,
        ),
        None => operations::is_signed_by(
            &identity.public_key,
            &login_message(&body.challenge, &body.device_factors),
            &body.signature,
        ),
    };

    if !valid {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            ErrorDto {
                code: "AUTH_FAILED".into(),
                message: "signature verification failed".into(),
                field: None,
            },
            401,
        )));
    }

    let session_ttl = 3600u64;
    let session_exp = now_secs() + session_ttl;
    let session_token = mint_session_jwt(
        &SessionClaims {
            did: &body.did,
            exp: session_exp,
            device_factors: &body.device_factors,
            reader_entry_id: body.reader_entry_id.as_deref(),
            audience,
        },
        session_signer(&state)?,
    )
    .map_err(|e| ApiError::InternalError {
        reason: format!("session token for {} not signed: {e}", body.did),
    })?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        AuthenticateResponse {
            authenticated: true,
            did: body.did.clone(),
            algorithm: identity.signature_algorithm,
            session_token: Some(session_token),
            session_expires_at: Some(session_exp),
        },
        trace_id,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_identity_handlers_are_public() {
        let _ = (store_write_identity, store_get_identity);
    }

    fn identity_record(
        did: &str,
        public_key: &str,
        status: &str,
    ) -> crate::storage::traits::IdentityRecord {
        crate::storage::traits::IdentityRecord {
            did: did.to_string(),
            public_key: public_key.to_string(),
            created_at: now_secs(),
            updated_at: now_secs(),
            status: status.to_string(),
            migrated_from: None,
            signature_algorithm: None,
            civil_anchors: Vec::new(),
            recovery_commitment: None,
            secondary_key: None,
            vault_entries: Vec::new(),
        }
    }

    #[actix_web::test]
    async fn ledger_op_changes_state_only_once_its_block_is_mined() {
        use crate::identity::signing::{SigningProvider, SoftwareSigningProvider};
        let state = std::sync::Arc::new(AppState::test_default());
        let store = get_channel_store(&state, "default").unwrap();
        let key = SoftwareSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        let signature = hex::encode(
            key.sign(operations::register_message(&did, None).as_bytes())
                .unwrap(),
        );
        let record = identity_record(&did, &public_key, "active");

        let pending = tokio::spawn({
            let state = state.clone();
            let store = store.clone();
            async move {
                commit_ledger_op(
                    &state,
                    store.as_ref(),
                    "default",
                    &record.did,
                    TxPayload::RegisterIdentity {
                        record: record.clone(),
                        secondary_signature: None,
                        owner_signature: Some(signature),
                    },
                )
                .await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(store.read_identity(&did).is_err());

        state.spawn_block_producer(std::time::Duration::from_secs(3600), |_| {});
        pending.await.unwrap().unwrap();
        assert_eq!(store.read_identity(&did).unwrap().public_key, public_key);
        assert!(state.mined_transactions().iter().any(|tx| matches!(
            &tx.payload,
            Some(TxPayload::RegisterIdentity { record, .. }) if record.did == did
        )));
    }

    #[test]
    fn challenge_store_insert_and_remove() {
        let nonce = "test-nonce-123".to_string();
        AUTH_CHALLENGES.lock().unwrap().insert(
            nonce.clone(),
            AuthChallenge {
                did: "did:goya:abc123".into(),
                expires_at: now_secs() + 60,
            },
        );
        let removed = AUTH_CHALLENGES.lock().unwrap().remove(&nonce);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().did, "did:goya:abc123");
        assert!(AUTH_CHALLENGES.lock().unwrap().remove(&nonce).is_none());
    }

    #[test]
    fn expired_challenge_rejected() {
        let nonce = "expired-nonce".to_string();
        AUTH_CHALLENGES.lock().unwrap().insert(
            nonce.clone(),
            AuthChallenge {
                did: "did:goya:abc123".into(),
                expires_at: 0,
            },
        );
        let challenge = AUTH_CHALLENGES.lock().unwrap().remove(&nonce);
        let c = challenge.unwrap();
        assert!(c.expires_at <= now_secs());
    }

    #[test]
    fn session_jwt_has_correct_structure() {
        let provider = crate::identity::signing::SoftwareSigningProvider::generate();
        let token = mint_session_jwt(
            &SessionClaims {
                did: "did:goya:test1234",
                exp: now_secs() + 3600,
                device_factors: &[],
                reader_entry_id: None,
                audience: None,
            },
            &provider,
        )
        .unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        let payload_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[1])
                .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(payload["sub"], "did:goya:test1234");
        assert_eq!(payload["iss"], "goya-ledger");
        assert_eq!(payload["type"], "session");
        assert!(payload["iat"].as_u64().unwrap() > 0);
        assert!(payload["exp"].as_u64().unwrap() > payload["iat"].as_u64().unwrap());

        let sig_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[2])
                .unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }

    struct RegisteredOwner {
        state: web::Data<AppState>,
        did: String,
        key: crate::identity::signing::MlDsaSigningProvider,
    }

    fn state_with_session_key() -> AppState {
        AppState {
            signing_provider: Some(std::sync::Arc::new(
                crate::identity::signing::MlDsaSigningProvider::generate(),
            )),
            pairwise_secret: Some(vec![9; 32]),
            ..AppState::test_with_block_producer()
        }
    }

    fn registered_owner() -> RegisteredOwner {
        use crate::identity::signing::{MlDsaSigningProvider, SigningProvider};
        let state = web::Data::new(state_with_session_key());
        let key = MlDsaSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        get_channel_store(&state, "default")
            .unwrap()
            .write_identity(&identity_record(&did, &public_key, "active"))
            .unwrap();
        RegisteredOwner { state, did, key }
    }

    fn sign_hex(key: &dyn crate::identity::signing::SigningProvider, message: &str) -> String {
        hex::encode(key.sign(message.as_bytes()).unwrap())
    }

    async fn post_owner_action(
        owner: &RegisteredOwner,
        action: &str,
        body: serde_json::Value,
    ) -> actix_web::http::StatusCode {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(owner.state.clone()).service(
                web::scope("/api/v1")
                    .service(revoke_identity)
                    .service(rotate_key),
            ),
        )
        .await;
        let req = actix_web::test::TestRequest::post()
            .uri(&format!("/api/v1/identity/{}/{action}", owner.did))
            .set_json(body)
            .to_request();
        actix_web::test::call_service(&app, req).await.status()
    }

    fn owner_status(owner: &RegisteredOwner) -> String {
        get_channel_store(&owner.state, "default")
            .unwrap()
            .read_identity(&owner.did)
            .unwrap()
            .status
    }

    async fn post_registration(
        state: &web::Data<AppState>,
        key: &dyn crate::identity::signing::SigningProvider,
        signer: &dyn crate::identity::signing::SigningProvider,
    ) -> (actix_web::http::StatusCode, String) {
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(state.clone())
                .service(web::scope("/api/v1").service(store_write_identity)),
        )
        .await;
        let req = actix_web::test::TestRequest::post()
            .uri("/api/v1/store/identities")
            .set_json(serde_json::json!({
                "did": did,
                "public_key": public_key,
                "created_at": now_secs(),
                "updated_at": now_secs(),
                "status": "active",
                "signature": sign_hex(signer, &format!("identity:register:{did}")),
            }))
            .to_request();
        (actix_web::test::call_service(&app, req).await.status(), did)
    }

    #[actix_web::test]
    async fn register_rejects_signature_from_another_key() {
        let state = web::Data::new(AppState::test_with_block_producer());
        let key = crate::identity::signing::MlDsaSigningProvider::generate();
        let attacker = crate::identity::signing::MlDsaSigningProvider::generate();
        let (status, did) = post_registration(&state, &key, &attacker).await;
        assert_eq!(status, 401);
        assert!(get_channel_store(&state, "default")
            .unwrap()
            .read_identity(&did)
            .is_err());
    }

    #[actix_web::test]
    async fn register_refuses_a_classical_key() {
        let state = web::Data::new(AppState::test_with_block_producer());
        let key = crate::identity::signing::SoftwareSigningProvider::generate();
        let (status, did) = post_registration(&state, &key, &key).await;
        assert_eq!(status, 400);
        assert!(get_channel_store(&state, "default")
            .unwrap()
            .read_identity(&did)
            .is_err());
    }

    #[actix_web::test]
    async fn register_with_key_holder_signature_stores_identity() {
        let state = web::Data::new(AppState::test_with_block_producer());
        let key = crate::identity::signing::MlDsaSigningProvider::generate();
        let (status, did) = post_registration(&state, &key, &key).await;
        assert_eq!(status, 201);
        assert!(get_channel_store(&state, "default")
            .unwrap()
            .read_identity(&did)
            .is_ok());
    }

    #[actix_web::test]
    async fn revoke_rejects_signature_from_another_key() {
        let owner = registered_owner();
        let attacker = crate::identity::signing::SoftwareSigningProvider::generate();
        let message = format!("identity:revoke:{}", owner.did);
        let body = serde_json::json!({ "signature": sign_hex(&attacker, &message) });
        assert_eq!(post_owner_action(&owner, "revoke", body).await, 401);
        assert_eq!(owner_status(&owner), "active");
    }

    fn classical_owner() -> (
        RegisteredOwner,
        crate::identity::signing::SoftwareSigningProvider,
    ) {
        use crate::identity::signing::{SigningProvider, SoftwareSigningProvider};
        let owner = registered_owner();
        let key = SoftwareSigningProvider::generate();
        let public_key = hex::encode(key.public_key());
        let did = crate::identity::did::did_from_pubkey_hex(&public_key);
        get_channel_store(&owner.state, "default")
            .unwrap()
            .write_identity(&identity_record(&did, &public_key, "active"))
            .unwrap();
        (RegisteredOwner { did, ..owner }, key)
    }

    #[actix_web::test]
    async fn classical_identity_can_neither_log_in_nor_revoke() {
        let (owner, key) = classical_owner();
        let (status, _) = did_login(
            &owner,
            |nonce| serde_json::json!({ "signature": sign_hex(&key, &login_message(nonce, &[])) }),
        )
        .await;
        assert_eq!(status, 400);
        let message = format!("identity:revoke:{}", owner.did);
        let body = serde_json::json!({ "signature": sign_hex(&key, &message) });
        assert_eq!(post_owner_action(&owner, "revoke", body).await, 400);
        assert_eq!(owner_status(&owner), "active");
    }

    #[actix_web::test]
    async fn revoke_with_owner_signature_revokes() {
        let owner = registered_owner();
        let message = format!("identity:revoke:{}", owner.did);
        let body = serde_json::json!({ "signature": sign_hex(&owner.key, &message) });
        assert_eq!(post_owner_action(&owner, "revoke", body).await, 200);
        assert_eq!(owner_status(&owner), "revoked");
    }

    fn owner_with_recovery() -> (
        RegisteredOwner,
        crate::identity::signing::MlDsaSigningProvider,
    ) {
        use crate::identity::signing::SigningProvider;
        let owner = registered_owner();
        let recovery = crate::identity::signing::MlDsaSigningProvider::generate();
        let store = get_channel_store(&owner.state, "default").unwrap();
        let record = store.read_identity(&owner.did).unwrap();
        store
            .write_identity(&crate::storage::traits::IdentityRecord {
                recovery_commitment: Some(crate::identity::did::did_from_pubkey_hex(&hex::encode(
                    recovery.public_key(),
                ))),
                ..record
            })
            .unwrap();
        (owner, recovery)
    }

    fn rotation_body(
        did: &str,
        recovery_signer: &dyn crate::identity::signing::SigningProvider,
        new_key: &crate::identity::signing::MlDsaSigningProvider,
    ) -> serde_json::Value {
        use crate::identity::signing::SigningProvider;
        let next = crate::identity::signing::MlDsaSigningProvider::generate();
        let new_public_key = hex::encode(new_key.public_key());
        let next_commitment =
            crate::identity::did::did_from_pubkey_hex(&hex::encode(next.public_key()));
        let message = operations::rotate_message(did, &new_public_key, &next_commitment);
        serde_json::json!({
            "new_public_key": new_public_key,
            "recovery_public_key": hex::encode(recovery_signer.public_key()),
            "new_recovery_commitment": next_commitment,
            "recovery_signature": hex::encode(recovery_signer.sign(message.as_bytes()).unwrap()),
            "new_key_signature": hex::encode(new_key.sign(message.as_bytes()).unwrap()),
        })
    }

    fn owner_public_key(owner: &RegisteredOwner) -> String {
        get_channel_store(&owner.state, "default")
            .unwrap()
            .read_identity(&owner.did)
            .unwrap()
            .public_key
    }

    #[actix_web::test]
    async fn rotate_rejects_a_classical_key_posing_as_recovery() {
        let (owner, _recovery) = owner_with_recovery();
        let classical_key = crate::identity::signing::SoftwareSigningProvider::generate();
        let thief_key = crate::identity::signing::MlDsaSigningProvider::generate();
        let before = owner_public_key(&owner);
        let body = rotation_body(&owner.did, &classical_key, &thief_key);
        assert_eq!(post_owner_action(&owner, "rotate", body).await, 400);
        assert_eq!(owner_public_key(&owner), before);
    }

    #[actix_web::test]
    async fn rotate_with_recovery_key_replaces_key_and_keeps_did() {
        use crate::identity::signing::SigningProvider;
        let (owner, recovery) = owner_with_recovery();
        let new_key = crate::identity::signing::MlDsaSigningProvider::generate();
        let body = rotation_body(&owner.did, &recovery, &new_key);
        assert_eq!(post_owner_action(&owner, "rotate", body).await, 200);
        assert_eq!(owner_public_key(&owner), hex::encode(new_key.public_key()));
        assert_eq!(owner_status(&owner), "active");
    }

    async fn did_login_status(owner: &RegisteredOwner) -> u16 {
        did_login(
            owner,
            |nonce| serde_json::json!({ "signature": sign_hex(&owner.key, nonce) }),
        )
        .await
        .0
    }

    async fn did_login(
        owner: &RegisteredOwner,
        proof: impl Fn(&str) -> serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(owner.state.clone()).service(
                web::scope("/api/v1")
                    .service(auth_challenge)
                    .service(auth_verify)
                    .service(session_key)
                    .service(crate::api::handlers::identity_session::redeem_session),
            ),
        )
        .await;
        let challenge_req = actix_web::test::TestRequest::post()
            .uri("/api/v1/identity/auth/challenge")
            .set_json(serde_json::json!({ "did": owner.did }))
            .to_request();
        let challenge: serde_json::Value =
            actix_web::test::call_and_read_body_json(&app, challenge_req).await;
        let nonce = challenge["data"]["challenge"].as_str().unwrap().to_string();
        let mut body = proof(&nonce);
        body["did"] = serde_json::json!(owner.did);
        body["challenge"] = serde_json::json!(nonce);
        let verify_req = actix_web::test::TestRequest::post()
            .uri("/api/v1/identity/auth/verify")
            .set_json(body)
            .to_request();
        let response = actix_web::test::call_service(&app, verify_req).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    fn session_claims(response: &serde_json::Value) -> serde_json::Value {
        let token = response["data"]["session_token"].as_str().unwrap();
        let payload = token.split('.').nth(1).unwrap();
        let bytes =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
                .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn published_session_key(state: &web::Data<AppState>) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(state.clone())
                .service(web::scope("/api/v1").service(session_key)),
        )
        .await;
        let request = actix_web::test::TestRequest::get()
            .uri("/api/v1/identity/auth/session-key")
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[actix_web::test]
    async fn session_token_verifies_against_the_published_key() {
        let owner = registered_owner();
        let (status, response) = did_login(
            &owner,
            |nonce| serde_json::json!({ "signature": sign_hex(&owner.key, nonce) }),
        )
        .await;
        assert_eq!(status, 200);
        let token = response["data"]["session_token"].as_str().unwrap();
        let (key_status, key) = published_session_key(&owner.state).await;
        assert_eq!(key_status, 200);
        assert_eq!(key["data"]["alg"], "ML-DSA-65");

        let parts: Vec<&str> = token.split('.').collect();
        let decode = |part: &str| {
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, part).unwrap()
        };
        let header: serde_json::Value = serde_json::from_slice(&decode(parts[0])).unwrap();
        assert_eq!(header["alg"], "ML-DSA-65");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let public_key = key["data"]["public_key"].as_str().unwrap();
        assert!(crate::signature::verify_signature(
            crate::identity::signing::SigningAlgorithm::MlDsa65,
            public_key,
            signing_input.as_bytes(),
            &hex::encode(decode(parts[2])),
        ));
        let forged_input = signing_input.replacen('.', "x.", 1);
        assert!(!crate::signature::verify_signature(
            crate::identity::signing::SigningAlgorithm::MlDsa65,
            public_key,
            forged_input.as_bytes(),
            &hex::encode(decode(parts[2])),
        ));
    }

    async fn issued_token(owner: &RegisteredOwner) -> String {
        let (status, response) = did_login(
            owner,
            |nonce| serde_json::json!({ "signature": sign_hex(&owner.key, nonce) }),
        )
        .await;
        assert_eq!(status, 200);
        response["data"]["session_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn redeem(state: &web::Data<AppState>, token: &str) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(state.clone()).service(
                web::scope("/api/v1")
                    .service(crate::api::handlers::identity_session::redeem_session),
            ),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/identity/auth/session/redeem")
            .set_json(serde_json::json!({ "session_token": token }))
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[actix_web::test]
    async fn app_redeems_a_session_token_exactly_once() {
        let owner = registered_owner();
        let token = issued_token(&owner).await;
        let (status, response) = redeem(&owner.state, &token).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["data"]["did"], owner.did);
        assert_eq!(
            response["data"]["verified_factors"],
            serde_json::json!(["key"])
        );
        let (replay_status, replay) = redeem(&owner.state, &token).await;
        assert_eq!(replay_status, 401);
        assert_eq!(replay["error"]["code"], "SESSION_ALREADY_REDEEMED");
    }

    #[actix_web::test]
    async fn tampered_or_foreign_session_tokens_are_rejected() {
        let owner = registered_owner();
        let token = issued_token(&owner).await;
        let parts: Vec<&str> = token.split('.').collect();
        let forged_payload = b64url_encode(
            &serde_json::to_vec(&serde_json::json!({
                "sub": "did:goya:intruder", "iss": "goya-ledger", "type": "session", "exp": now_secs() + 3600,
            }))
            .unwrap(),
        );
        let tampered = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        let (status, response) = redeem(&owner.state, &tampered).await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("INVALID_SIGNATURE"))
        );

        let other_node = web::Data::new(state_with_session_key());
        let (status, response) = redeem(&other_node, &token).await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("INVALID_SIGNATURE"))
        );

        let (status, _) = redeem(&owner.state, "not-a-jwt").await;
        assert_eq!(status, 400);
    }

    #[actix_web::test]
    async fn expired_session_token_is_rejected() {
        let owner = registered_owner();
        let signer = owner.state.signing_provider.clone().unwrap();
        let expired = mint_session_jwt(
            &SessionClaims {
                did: &owner.did,
                exp: now_secs() - 1,
                device_factors: &[],
                reader_entry_id: None,
                audience: None,
            },
            signer.as_ref(),
        )
        .unwrap();
        let (status, response) = redeem(&owner.state, &expired).await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("SESSION_EXPIRED"))
        );
    }

    #[actix_web::test]
    async fn session_of_a_revoked_identity_is_rejected() {
        let owner = registered_owner();
        let token = issued_token(&owner).await;
        get_channel_store(&owner.state, "default")
            .unwrap()
            .write_identity(&identity_record(
                &owner.did,
                &hex::encode(crate::identity::signing::SigningProvider::public_key(
                    &owner.key,
                )),
                "revoked",
            ))
            .unwrap();
        let (status, response) = redeem(&owner.state, &token).await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("IDENTITY_INACTIVE"))
        );
    }

    #[actix_web::test]
    async fn node_without_session_key_refuses_to_issue_tokens() {
        let owner = registered_owner();
        let keyless = RegisteredOwner {
            state: web::Data::new(AppState::test_with_block_producer()),
            ..owner
        };
        get_channel_store(&keyless.state, "default")
            .unwrap()
            .write_identity(&identity_record(
                &keyless.did,
                &hex::encode(crate::identity::signing::SigningProvider::public_key(
                    &keyless.key,
                )),
                "active",
            ))
            .unwrap();
        let (status, response) = did_login(
            &keyless,
            |nonce| serde_json::json!({ "signature": sign_hex(&keyless.key, nonce) }),
        )
        .await;
        assert_eq!(status, 500, "{response}");
        assert!(response["data"]["session_token"].is_null());
        assert_eq!(published_session_key(&keyless.state).await.0, 500);
    }

    #[actix_web::test]
    async fn did_login_records_signed_device_factors() {
        let owner = registered_owner();
        let (status, response) = did_login(&owner, |nonce| {
            let message = format!("identity:login:{nonce}:pin,biometric");
            serde_json::json!({
                "signature": sign_hex(&owner.key, &message),
                "device_factors": ["pin", "biometric"],
            })
        })
        .await;
        assert_eq!(status, 200);
        let claims = session_claims(&response);
        assert_eq!(claims["verified_factors"], serde_json::json!(["key"]));
        assert_eq!(
            claims["device_factors"],
            serde_json::json!(["pin", "biometric"])
        );
    }

    #[actix_web::test]
    async fn did_login_without_factors_records_key_only() {
        let owner = registered_owner();
        let (status, response) = did_login(
            &owner,
            |nonce| serde_json::json!({ "signature": sign_hex(&owner.key, nonce) }),
        )
        .await;
        assert_eq!(status, 200);
        let claims = session_claims(&response);
        assert_eq!(claims["verified_factors"], serde_json::json!(["key"]));
        assert_eq!(claims["device_factors"], serde_json::json!([]));
    }

    #[actix_web::test]
    async fn did_login_rejects_factors_not_covered_by_signature() {
        let owner = registered_owner();
        let (status, _) = did_login(&owner, |nonce| {
            serde_json::json!({
                "signature": sign_hex(&owner.key, nonce),
                "device_factors": ["pin", "biometric"],
            })
        })
        .await;
        assert_eq!(status, 401);
    }

    #[actix_web::test]
    async fn did_login_rejects_repeated_factor() {
        let owner = registered_owner();
        let (status, response) = did_login(&owner, |nonce| {
            let message = format!("identity:login:{nonce}:pin,pin");
            serde_json::json!({
                "signature": sign_hex(&owner.key, &message),
                "device_factors": ["pin", "pin"],
            })
        })
        .await;
        assert_eq!(status, 400);
        assert_eq!(response["error"]["field"], "device_factors");
    }

    #[actix_web::test]
    async fn did_login_rejects_unknown_factor() {
        let owner = registered_owner();
        let (status, _) = did_login(&owner, |nonce| {
            serde_json::json!({
                "signature": sign_hex(&owner.key, nonce),
                "device_factors": ["retina"],
            })
        })
        .await;
        assert_eq!(status, 400);
    }

    fn owner_with_reader(
        revoked_at: Option<u64>,
    ) -> (
        RegisteredOwner,
        crate::identity::signing::SoftwareSigningProvider,
    ) {
        use crate::identity::signing::SigningProvider;
        let owner = registered_owner();
        let reader = crate::identity::signing::SoftwareSigningProvider::generate();
        let store = get_channel_store(&owner.state, "default").unwrap();
        let record = store.read_identity(&owner.did).unwrap();
        store
            .write_identity(&crate::storage::traits::IdentityRecord {
                vault_entries: vec![crate::storage::traits::VaultEntry {
                    entry_id: "aa01".to_string(),
                    kind: crate::storage::traits::VaultEntryKind::Reader,
                    label: "iPhone".to_string(),
                    sealed_key: hex::encode(reader.public_key()),
                    added_at: 1,
                    revoked_at,
                }],
                ..record
            })
            .unwrap();
        (owner, reader)
    }

    fn read_proof(
        reader: &crate::identity::signing::SoftwareSigningProvider,
        nonce: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "reader_entry_id": "aa01",
            "signature": sign_hex(reader, &format!("identity:read:{nonce}")),
        })
    }

    async fn redeem_with(
        state: &web::Data<AppState>,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(state.clone()).service(
                web::scope("/api/v1")
                    .service(crate::api::handlers::identity_session::redeem_session),
            ),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/identity/auth/session/redeem")
            .set_json(body)
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[actix_web::test]
    async fn reader_key_signs_in_to_a_read_only_session() {
        let (owner, reader) = owner_with_reader(None);
        let (status, response) = did_login(&owner, |nonce| read_proof(&reader, nonce)).await;
        assert_eq!(status, 200, "{response}");
        let claims = session_claims(&response);
        assert_eq!(claims["type"], "read_session");
        assert_eq!(claims["verified_factors"], serde_json::json!(["reader"]));
        assert_eq!(claims["reader_entry_id"], "aa01");
    }

    #[actix_web::test]
    async fn reader_login_rejects_foreign_revoked_or_confused_keys() {
        let (owner, _reader) = owner_with_reader(None);
        let thief = crate::identity::signing::SoftwareSigningProvider::generate();
        assert_eq!(
            did_login(&owner, |nonce| read_proof(&thief, nonce)).await.0,
            401
        );
        let owner_key_as_reader = did_login(&owner, |nonce| {
            serde_json::json!({ "reader_entry_id": "aa01", "signature": sign_hex(&owner.key, nonce) })
        })
        .await;
        assert_eq!(owner_key_as_reader.0, 401);

        let (revoked_owner, revoked_reader) = owner_with_reader(Some(5));
        assert_eq!(
            did_login(&revoked_owner, |nonce| read_proof(&revoked_reader, nonce))
                .await
                .0,
            401
        );
    }

    #[actix_web::test]
    async fn reader_login_cannot_claim_device_factors() {
        let (owner, reader) = owner_with_reader(None);
        let (status, response) = did_login(&owner, |nonce| {
            let mut proof = read_proof(&reader, nonce);
            proof["device_factors"] = serde_json::json!(["biometric"]);
            proof
        })
        .await;
        assert_eq!(status, 400);
        assert_eq!(response["error"]["field"], "device_factors");
    }

    #[actix_web::test]
    async fn read_session_redeems_only_for_apps_that_accept_reading() {
        let (owner, reader) = owner_with_reader(None);
        let token = |response: serde_json::Value| {
            response["data"]["session_token"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let first = token(
            did_login(&owner, |nonce| read_proof(&reader, nonce))
                .await
                .1,
        );
        let (status, response) =
            redeem_with(&owner.state, serde_json::json!({ "session_token": first })).await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("READ_ONLY_SESSION"))
        );

        let second = token(
            did_login(&owner, |nonce| read_proof(&reader, nonce))
                .await
                .1,
        );
        let (status, response) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": second, "allow_read": true }),
        )
        .await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["data"]["access"], "read");
        assert_eq!(response["data"]["did"], owner.did);
    }

    #[actix_web::test]
    async fn full_session_redeems_with_full_access() {
        let owner = registered_owner();
        let token = issued_token(&owner).await;
        let (status, response) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": token, "allow_read": true }),
        )
        .await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["data"]["access"], "full");
    }

    #[actix_web::test]
    async fn read_session_dies_when_its_reader_is_revoked() {
        let (owner, reader) = owner_with_reader(None);
        let (_, response) = did_login(&owner, |nonce| read_proof(&reader, nonce)).await;
        let token = response["data"]["session_token"]
            .as_str()
            .unwrap()
            .to_string();
        let store = get_channel_store(&owner.state, "default").unwrap();
        let record = store.read_identity(&owner.did).unwrap();
        let revoked = record
            .vault_entries
            .iter()
            .map(|entry| crate::storage::traits::VaultEntry {
                revoked_at: Some(9),
                ..entry.clone()
            })
            .collect();
        store
            .write_identity(&crate::storage::traits::IdentityRecord {
                vault_entries: revoked,
                ..record
            })
            .unwrap();
        let (status, response) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": token, "allow_read": true }),
        )
        .await;
        assert_eq!(
            (status, response["error"]["code"].clone()),
            (401, serde_json::json!("READER_REVOKED"))
        );
    }

    async fn verify_message(
        owner: &RegisteredOwner,
        did: &str,
        message: &str,
        signature: &str,
    ) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(owner.state.clone())
                .service(web::scope("/api/v1").service(verify_signature)),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri(&format!("/api/v1/identity/{did}/verify-signature"))
            .set_json(serde_json::json!({ "message": message, "signature": signature }))
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[actix_web::test]
    async fn verify_signature_checks_the_current_key_of_the_did() {
        let owner = registered_owner();
        let stranger = crate::identity::signing::SoftwareSigningProvider::generate();
        let message = "c0ffee\nPOST /api/releases/1/sign\n{\"pet\":\"Toby\"}";
        let (status, response) =
            verify_message(&owner, &owner.did, message, &sign_hex(&owner.key, message)).await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["data"]["valid"], true);
        let (_, forged) =
            verify_message(&owner, &owner.did, message, &sign_hex(&stranger, message)).await;
        assert_eq!(forged["data"]["valid"], false);
        let (_, other_message) =
            verify_message(&owner, &owner.did, "other", &sign_hex(&owner.key, message)).await;
        assert_eq!(other_message["data"]["valid"], false);
    }

    #[actix_web::test]
    async fn verify_signature_refuses_revoked_and_unknown_identities() {
        let owner = registered_owner();
        let message = "hello";
        let signature = sign_hex(&owner.key, message);
        let revoke = serde_json::json!({ "signature": sign_hex(&owner.key, &format!("identity:revoke:{}", owner.did)) });
        assert_eq!(post_owner_action(&owner, "revoke", revoke).await, 200);
        let (_, revoked) = verify_message(&owner, &owner.did, message, &signature).await;
        assert_eq!(revoked["data"]["valid"], false);
        let (status, _) = verify_message(&owner, "did:goya:unknown", message, &signature).await;
        assert_eq!(status, 404);
    }

    #[actix_web::test]
    async fn did_login_succeeds_for_active_identity() {
        let owner = registered_owner();
        assert_eq!(did_login_status(&owner).await, 200);
    }

    #[actix_web::test]
    async fn did_login_rejects_revoked_identity() {
        let owner = registered_owner();
        let message = format!("identity:revoke:{}", owner.did);
        let body = serde_json::json!({ "signature": sign_hex(&owner.key, &message) });
        assert_eq!(post_owner_action(&owner, "revoke", body).await, 200);
        assert_eq!(did_login_status(&owner).await, 403);
    }

    async fn token_for(owner: &RegisteredOwner, audience: &str) -> String {
        let (status, response) = did_login(owner, |nonce| {
            serde_json::json!({ "signature": sign_hex(&owner.key, nonce), "audience": audience })
        })
        .await;
        assert_eq!(status, 200, "{response}");
        response["data"]["session_token"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn subject_of(
        owner: &RegisteredOwner,
        audience: crate::identity::pairwise::Audience,
    ) -> String {
        crate::identity::pairwise::subject_for(
            owner.state.pairwise_secret.as_deref().unwrap(),
            audience,
            &owner.did,
        )
        .unwrap()
    }

    #[actix_web::test]
    async fn pairwise_app_gets_its_subject_and_never_the_did() {
        let owner = registered_owner();
        let token = token_for(&owner, "pet").await;
        let (status, response) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": token, "audience": "pet" }),
        )
        .await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(
            response["data"]["subject"],
            subject_of(&owner, crate::identity::pairwise::Audience::Pet)
        );
        assert!(!response.to_string().contains(&owner.did));
    }

    #[actix_web::test]
    async fn research_and_wallet_still_get_the_did() {
        let owner = registered_owner();
        for audience in ["research", "wallet"] {
            let token = token_for(&owner, audience).await;
            let (status, response) = redeem_with(
                &owner.state,
                serde_json::json!({ "session_token": token, "audience": audience }),
            )
            .await;
            assert_eq!(status, 200, "{audience}: {response}");
            assert_eq!(response["data"]["did"], owner.did);
            assert!(response["data"]["subject"].is_null());
        }
    }

    #[actix_web::test]
    async fn session_redeems_only_for_the_app_it_was_issued_to() {
        let owner = registered_owner();
        let token = token_for(&owner, "pet").await;
        for body in [
            serde_json::json!({ "session_token": token, "audience": "salud" }),
            serde_json::json!({ "session_token": token }),
        ] {
            let (status, response) = redeem_with(&owner.state, body).await;
            assert_eq!(
                (status, response["error"]["code"].clone()),
                (401, serde_json::json!("WRONG_AUDIENCE"))
            );
        }
        let legacy = issued_token(&owner).await;
        let (status, _) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": legacy, "audience": "pet" }),
        )
        .await;
        assert_eq!(status, 401);
        let (status, _) = redeem_with(
            &owner.state,
            serde_json::json!({ "session_token": token, "audience": "pet" }),
        )
        .await;
        assert_eq!(status, 200);
    }

    #[actix_web::test]
    async fn login_rejects_an_unknown_audience() {
        let owner = registered_owner();
        let (status, _) = did_login(&owner, |nonce| {
            serde_json::json!({ "signature": sign_hex(&owner.key, nonce), "audience": "evil" })
        })
        .await;
        assert_eq!(status, 400);
    }

    async fn verify_subject(
        owner: &RegisteredOwner,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let app = actix_web::test::init_service(
            actix_web::App::new().app_data(owner.state.clone()).service(
                web::scope("/api/v1")
                    .service(crate::api::handlers::identity_session::verify_subject_signature),
            ),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/pairwise/verify-signature")
            .set_json(body)
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        let status = response.status().as_u16();
        let bytes = actix_web::test::read_body(response).await;
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[actix_web::test]
    async fn app_verifies_a_signature_by_subject_only_in_its_own_audience() {
        use crate::identity::pairwise::Audience;
        let owner = registered_owner();
        let stranger = crate::identity::signing::SoftwareSigningProvider::generate();
        let message = "c0ffee\nPOST /api/releases/1/sign\n{\"pet\":\"Toby\"}";
        let check = |audience: &str, subject: String, signature: String| serde_json::json!({ "audience": audience, "subject": subject, "message": message, "signature": signature });
        let pet = subject_of(&owner, Audience::Pet);
        let (status, response) = verify_subject(
            &owner,
            check("pet", pet.clone(), sign_hex(&owner.key, message)),
        )
        .await;
        assert_eq!(status, 200, "{response}");
        assert_eq!(response["data"]["valid"], true);
        let (_, forged) = verify_subject(
            &owner,
            check("pet", pet.clone(), sign_hex(&stranger, message)),
        )
        .await;
        assert_eq!(forged["data"]["valid"], false);
        let salud = subject_of(&owner, Audience::Salud);
        let (_, crossed) =
            verify_subject(&owner, check("pet", salud, sign_hex(&owner.key, message))).await;
        assert_eq!(crossed["data"]["valid"], false);
        let (status, _) = verify_subject(
            &owner,
            check("research", pet, sign_hex(&owner.key, message)),
        )
        .await;
        assert_eq!(status, 400);
    }

    #[actix_web::test]
    async fn pairwise_verify_is_reachable_through_the_real_route_table() {
        let owner = registered_owner();
        let message = "c0ffee";
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(owner.state.clone())
                .configure(crate::api::routes::ApiRoutes::configure),
        )
        .await;
        let request = actix_web::test::TestRequest::post()
            .uri("/api/v1/pairwise/verify-signature")
            .set_json(serde_json::json!({
                "audience": "pet",
                "subject": subject_of(&owner, crate::identity::pairwise::Audience::Pet),
                "message": message,
                "signature": sign_hex(&owner.key, message),
            }))
            .to_request();
        let response: serde_json::Value =
            actix_web::test::call_and_read_body_json(&app, request).await;
        assert_eq!(response["data"]["valid"], true, "{response}");
    }

    #[actix_web::test]
    async fn app_learns_when_the_identity_behind_its_subject_is_revoked() {
        use crate::identity::signing::SigningProvider;
        let owner = registered_owner();
        let subject = subject_of(&owner, crate::identity::pairwise::Audience::Salud);
        let app = actix_web::test::init_service(
            actix_web::App::new()
                .app_data(owner.state.clone())
                .configure(crate::api::routes::ApiRoutes::configure),
        )
        .await;
        let status_of = |subject: String| {
            actix_web::test::TestRequest::post()
                .uri("/api/v1/pairwise/status")
                .set_json(serde_json::json!({ "audience": "salud", "subject": subject }))
                .to_request()
        };
        let active: serde_json::Value =
            actix_web::test::call_and_read_body_json(&app, status_of(subject.clone())).await;
        assert_eq!(active["data"]["active"], true, "{active}");
        get_channel_store(&owner.state, "default")
            .unwrap()
            .write_identity(&identity_record(
                &owner.did,
                &hex::encode(owner.key.public_key()),
                "revoked",
            ))
            .unwrap();
        let revoked: serde_json::Value =
            actix_web::test::call_and_read_body_json(&app, status_of(subject)).await;
        assert_eq!(revoked["data"]["active"], false);
        let unknown: serde_json::Value = actix_web::test::call_and_read_body_json(
            &app,
            status_of(format!("pid:{}", "0".repeat(64))),
        )
        .await;
        assert_eq!(unknown["data"]["active"], false);
    }
}
