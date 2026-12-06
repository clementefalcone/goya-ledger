//! Invitation endpoints — invite users to governance proposals via alias.
//!
//! Endpoints:
//! - POST /governance/invitations          — create an invitation
//! - GET  /governance/invitations?voter=X  — list invitations for a voter (by commitment)
//! - POST /governance/invitations/respond  — accept or reject an invitation

use crate::api::errors::{ApiResponse, ApiResult, ErrorDto};
use crate::api::handlers::channels::{channel_id_from_req, get_channel_store};
use crate::api::handlers::versioned::signed_state_message;
use crate::app_state::AppState;
use crate::identity::signing::SigningAlgorithm;
use crate::identity::state_version::{
    lock_state_changes, read_version, record_change, StateChange, VersionClaim,
};
use crate::signature::{BiometricEvidence, SignatureLevel};
use crate::storage::traits::Invitation;
use actix_web::{get, post, web, HttpRequest, HttpResponse};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

/// Max proposal IDs per invitation (anti-spam).
const MAX_PROPOSALS_PER_INVITATION: usize = 20;

fn err_dto(code: &str, msg: &str) -> ErrorDto {
    ErrorDto {
        code: code.to_string(),
        message: msg.to_string(),
        field: None,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ── Request types ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CreateInvitationRequest {
    pub from_did: String,
    /// Ed25519 public key of the inviter (hex, 64 chars = 32 bytes).
    pub public_key: String,
    /// Alias commitment of the invitee.
    pub to_commitment: String,
    /// Proposal IDs to invite the user to (max 20).
    pub proposal_ids: Vec<u64>,
    /// Signature from the inviter (hex).
    pub signature: String,
    #[serde(default)]
    pub signature_level: SignatureLevel,
    #[serde(default)]
    pub signature_algorithm: SigningAlgorithm,
    #[serde(default)]
    pub biometric_evidence: Vec<BiometricEvidence>,
    #[serde(flatten)]
    pub claim: VersionClaim,
}

#[derive(Deserialize)]
pub struct InvitationQuery {
    /// Voter address or commitment to filter by.
    pub voter: Option<String>,
    pub sender: Option<String>,
}

#[derive(Deserialize)]
pub struct RespondInvitationRequest {
    pub invitation_id: String,
    /// Ed25519 public key of the invitee (hex, 64 chars = 32 bytes).
    pub public_key: String,
    pub accepted: bool,
    /// Signature from the invitee (hex).
    pub signature: String,
    #[serde(default)]
    pub signature_level: SignatureLevel,
    #[serde(default)]
    pub signature_algorithm: SigningAlgorithm,
    #[serde(default)]
    pub biometric_evidence: Vec<BiometricEvidence>,
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// POST /api/v1/governance/invitations
#[post("/governance/invitations")]
pub async fn create_invitation(
    state: web::Data<AppState>,
    body: web::Json<CreateInvitationRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    crate::api::handlers::algorithm_quarantine::require_live_algorithm(
        store.as_ref(),
        body.signature_algorithm,
    )?;

    // Validate proposal count
    if body.proposal_ids.is_empty() {
        return Ok(HttpResponse::BadRequest().json(ApiResponse::<()>::error(
            err_dto("INVALID_PROPOSALS", "at least one proposal_id is required"),
            400,
        )));
    }
    if body.proposal_ids.len() > MAX_PROPOSALS_PER_INVITATION {
        return Ok(HttpResponse::BadRequest().json(ApiResponse::<()>::error(
            err_dto(
                "TOO_MANY_PROPOSALS",
                &format!("max {MAX_PROPOSALS_PER_INVITATION} proposal_ids per invitation"),
            ),
            400,
        )));
    }

    // Verify the invitee commitment exists and is active
    match store.read_alias(&body.to_commitment) {
        Ok(entry) if entry.status == "active" => {}
        _ => {
            return Ok(HttpResponse::NotFound().json(ApiResponse::<()>::error(
                err_dto(
                    "ALIAS_NOT_FOUND",
                    "invitee alias commitment not found or not active",
                ),
                404,
            )));
        }
    }

    // Rate limit: max 5 invitations per hour per from_did
    let recent = store
        .list_invitations_by_sender(&body.from_did)
        .unwrap_or_default();
    let one_hour_ago = now_secs().saturating_sub(3600);
    let recent_count = recent
        .iter()
        .filter(|i| i.created_at > one_hour_ago)
        .count();
    if recent_count >= 5 {
        return Ok(
            HttpResponse::TooManyRequests().json(ApiResponse::<()>::error(
                err_dto("RATE_LIMITED", "max 5 invitations per hour per DID"),
                429,
            )),
        );
    }

    // Validate FES/FEA constraints
    if let Err(e) = crate::signature::validate_fes_fea(
        body.signature_level,
        body.signature_algorithm,
        &body.biometric_evidence,
        &body.public_key,
    ) {
        return Ok(HttpResponse::BadRequest().json(ApiResponse::<()>::error(
            err_dto("VALIDATION", &e.to_string()),
            400,
        )));
    }
    let base_payload = format!(
        "{}:{}",
        body.to_commitment,
        body.proposal_ids
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    let content = match body.signature_level {
        SignatureLevel::Simple => base_payload,
        _ => format!(
            "{}:{}",
            base_payload,
            crate::signature::compute_biometrics_hash(&body.biometric_evidence)
        ),
    };
    let change = StateChange {
        resource: "invitation",
        action: "create",
        key: &body.from_did,
        content: &content,
    };
    let _state_guard = lock_state_changes();
    let sign_payload = signed_state_message(store.as_ref(), &change, &body.claim)?;
    if !crate::identity::operations::key_controls_did(
        store.as_ref(),
        &body.from_did,
        &body.public_key,
    ) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto("SIGNER_MISMATCH", "public_key does not control from_did"),
            401,
        )));
    }
    if !crate::signature::verify_signature(
        body.signature_algorithm,
        &body.public_key,
        sign_payload.as_bytes(),
        &body.signature,
    ) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto("INVALID_SIGNATURE", "signature verification failed"),
            401,
        )));
    }

    let invitation = Invitation {
        id: uuid::Uuid::new_v4().to_string(),
        from_did: body.from_did.clone(),
        to_commitment: body.to_commitment.clone(),
        proposal_ids: body.proposal_ids.clone(),
        signature: body.signature.clone(),
        created_at: now_secs(),
        responded: false,
        accepted: false,
        signature_level: body.signature_level,
        signature_algorithm: body.signature_algorithm,
        biometric_evidence: body.biometric_evidence.clone(),
    };

    store.write_invitation(&invitation).map_err(|e| {
        crate::api::errors::ApiError::StorageError {
            reason: e.to_string(),
        }
    })?;
    let version = record_change(store.as_ref(), &change, &sign_payload).map_err(|e| {
        crate::api::errors::ApiError::StorageError {
            reason: e.to_string(),
        }
    })?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "invitation_id": invitation.id,
            "from_did": invitation.from_did,
            "to_commitment": invitation.to_commitment,
            "proposal_ids": invitation.proposal_ids,
            "version": version.version,
            "head_hash": version.head_hash,
        }),
        trace,
    )))
}

/// GET /api/v1/governance/invitations?voter={commitment}
#[get("/governance/invitations")]
pub async fn list_invitations(
    state: web::Data<AppState>,
    query: web::Query<InvitationQuery>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;

    if let Some(ref sender) = query.sender {
        let version = read_version(store.as_ref(), "invitation", sender).map_err(|e| {
            crate::api::errors::ApiError::StorageError {
                reason: e.to_string(),
            }
        })?;
        let invitations = store.list_invitations_by_sender(sender).map_err(|e| {
            crate::api::errors::ApiError::StorageError {
                reason: e.to_string(),
            }
        })?;
        return Ok(HttpResponse::Ok().json(ApiResponse::success(
            serde_json::json!({
                "invitations": invitations,
                "version": version.version,
                "head_hash": version.head_hash,
            }),
            trace,
        )));
    }
    let invitations = if let Some(ref voter) = query.voter {
        store
            .list_invitations_by_commitment(voter)
            .unwrap_or_default()
    } else {
        return Ok(HttpResponse::BadRequest().json(ApiResponse::<()>::error(
            err_dto(
                "MISSING_PARAM",
                "voter or sender query parameter is required",
            ),
            400,
        )));
    };

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({ "invitations": invitations }),
        trace,
    )))
}

/// POST /api/v1/governance/invitations/respond
#[post("/governance/invitations/respond")]
pub async fn respond_invitation(
    state: web::Data<AppState>,
    body: web::Json<RespondInvitationRequest>,
    req: HttpRequest,
) -> ApiResult<HttpResponse> {
    let trace = uuid::Uuid::new_v4().to_string();
    let channel = channel_id_from_req(&req);
    let store = get_channel_store(&state, channel)?;
    crate::api::handlers::algorithm_quarantine::require_live_algorithm(
        store.as_ref(),
        body.signature_algorithm,
    )?;

    let invitation = match store.read_invitation(&body.invitation_id) {
        Ok(inv) => inv,
        Err(_) => {
            return Ok(HttpResponse::NotFound().json(ApiResponse::<()>::error(
                err_dto("NOT_FOUND", "invitation not found"),
                404,
            )));
        }
    };

    if invitation.responded {
        return Ok(HttpResponse::Conflict().json(ApiResponse::<()>::error(
            err_dto(
                "ALREADY_RESPONDED",
                "this invitation has already been responded to",
            ),
            409,
        )));
    }

    // Validate FES/FEA constraints
    if let Err(e) = crate::signature::validate_fes_fea(
        body.signature_level,
        body.signature_algorithm,
        &body.biometric_evidence,
        &body.public_key,
    ) {
        return Ok(HttpResponse::BadRequest().json(ApiResponse::<()>::error(
            err_dto("VALIDATION", &e.to_string()),
            400,
        )));
    }
    let base_payload = format!("{}:{}", body.invitation_id, body.accepted);
    let sign_payload = match body.signature_level {
        SignatureLevel::Simple => base_payload,
        _ => format!(
            "{}:{}",
            base_payload,
            crate::signature::compute_biometrics_hash(&body.biometric_evidence)
        ),
    };
    if !crate::signature::verify_signature(
        body.signature_algorithm,
        &body.public_key,
        sign_payload.as_bytes(),
        &body.signature,
    ) {
        return Ok(HttpResponse::Unauthorized().json(ApiResponse::<()>::error(
            err_dto("INVALID_SIGNATURE", "signature verification failed"),
            401,
        )));
    }

    // Update invitation
    let updated = Invitation {
        responded: true,
        accepted: body.accepted,
        ..invitation
    };
    store
        .write_invitation(&updated)
        .map_err(|e| crate::api::errors::ApiError::StorageError {
            reason: e.to_string(),
        })?;

    Ok(HttpResponse::Ok().json(ApiResponse::success(
        serde_json::json!({
            "invitation_id": body.invitation_id,
            "accepted": body.accepted,
        }),
        trace,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{test, App};

    fn make_app_data() -> web::Data<AppState> {
        web::Data::new(AppState::test_default())
    }

    fn dummy_sig() -> String {
        "aa".repeat(32)
    }

    // ── create_invitation: input validation ─────────────────────────

    #[actix_web::test]
    async fn create_rejects_empty_proposal_ids() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(create_invitation)),
        )
        .await;

        let req = test::TestRequest::post()
            .uri("/api/v1/governance/invitations")
            .set_json(serde_json::json!({
                "from_did": "did:goya:alice",
                "public_key": "aa".repeat(32),
                "to_commitment": "bb".repeat(32),
                "proposal_ids": [],
                "signature": dummy_sig(),
                "version": 1,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 400);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"]["code"], "INVALID_PROPOSALS");
    }

    #[actix_web::test]
    async fn create_rejects_too_many_proposals() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(create_invitation)),
        )
        .await;

        let ids: Vec<u64> = (1..=21).collect();
        let req = test::TestRequest::post()
            .uri("/api/v1/governance/invitations")
            .set_json(serde_json::json!({
                "from_did": "did:goya:alice",
                "public_key": "aa".repeat(32),
                "to_commitment": "bb".repeat(32),
                "proposal_ids": ids,
                "signature": dummy_sig(),
                "version": 1,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 400);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"]["code"], "TOO_MANY_PROPOSALS");
    }

    #[actix_web::test]
    async fn create_rejects_unknown_alias() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(create_invitation)),
        )
        .await;

        let req = test::TestRequest::post()
            .uri("/api/v1/governance/invitations")
            .set_json(serde_json::json!({
                "from_did": "did:goya:alice",
                "public_key": "aa".repeat(32),
                "to_commitment": "cc".repeat(32),
                "proposal_ids": [1],
                "signature": dummy_sig(),
                "version": 1,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 404);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"]["code"], "ALIAS_NOT_FOUND");
    }

    // ── list_invitations: missing param ─────────────────────────────

    #[actix_web::test]
    async fn list_rejects_missing_voter() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(list_invitations)),
        )
        .await;

        let req = test::TestRequest::get()
            .uri("/api/v1/governance/invitations")
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 400);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"]["code"], "MISSING_PARAM");
    }

    // ── respond_invitation: not found ───────────────────────────────

    #[actix_web::test]
    async fn respond_rejects_unknown_invitation() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(respond_invitation)),
        )
        .await;

        let req = test::TestRequest::post()
            .uri("/api/v1/governance/invitations/respond")
            .set_json(serde_json::json!({
                "invitation_id": "nonexistent",
                "public_key": "aa".repeat(32),
                "accepted": true,
                "signature": dummy_sig(),
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 404);
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["error"]["code"], "NOT_FOUND");
    }

    // ── list with voter returns empty ───────────────────────────────

    #[actix_web::test]
    async fn list_with_voter_returns_empty() {
        let state = make_app_data();
        let app = test::init_service(
            App::new()
                .app_data(state)
                .service(web::scope("/api/v1").service(list_invitations)),
        )
        .await;

        let req = test::TestRequest::get()
            .uri("/api/v1/governance/invitations?voter=somecommitment")
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 200);
    }
}
