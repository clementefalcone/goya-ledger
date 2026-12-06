use crate::api::errors::{ApiError, ApiResponse, ApiResult};
use crate::api::handlers::channels::get_channel_store;
use crate::api::handlers::identity::{commit_ledger_op, identity_op_error};
use crate::app_state::AppState;
use crate::crypto::quarantine::{self, QuarantineOrder, MAINNET_AUTHORITY_PUBLIC_KEY};
use crate::storage::traits::TxPayload;
use actix_web::{get, post, web, HttpResponse};

const AUTHORITY: &str = "algorithm-authority";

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
