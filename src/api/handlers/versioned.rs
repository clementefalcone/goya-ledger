use crate::api::errors::ApiError;
use crate::identity::state_version::{
    message_to_sign, StateChange, StateVersionError, VersionClaim,
};
use crate::storage::traits::BlockStore;
use actix_web::HttpRequest;

pub fn signed_state_message(
    store: &dyn BlockStore,
    change: &StateChange,
    claim: Option<&VersionClaim>,
    req: &HttpRequest,
) -> Result<String, ApiError> {
    let message = message_to_sign(store, change, claim).map_err(|e| match e {
        StateVersionError::AmbiguousKey(reason) => ApiError::ValidationError {
            field: "key".to_string(),
            reason,
        },
        _ => ApiError::Conflict {
            reason: e.to_string(),
        },
    })?;
    if claim.is_none() {
        log::info!(
            target: "unversioned_signed_write",
            "endpoint={} user_agent={}",
            req.path(),
            req.headers()
                .get(actix_web::http::header::USER_AGENT)
                .and_then(|agent| agent.to_str().ok())
                .unwrap_or("-")
        );
    }
    Ok(message)
}
