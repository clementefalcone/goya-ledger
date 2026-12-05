use crate::api::errors::ApiError;
use crate::identity::state_version::{
    message_to_sign, StateChange, StateVersionError, VersionClaim,
};
use crate::storage::traits::BlockStore;

pub fn signed_state_message(
    store: &dyn BlockStore,
    change: &StateChange,
    claim: &VersionClaim,
) -> Result<String, ApiError> {
    message_to_sign(store, change, claim).map_err(|e| match e {
        StateVersionError::AmbiguousKey(reason) => ApiError::ValidationError {
            field: "key".to_string(),
            reason,
        },
        StateVersionError::Stale(reason) => ApiError::Conflict { reason },
    })
}
