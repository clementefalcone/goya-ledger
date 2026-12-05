use crate::storage::errors::StorageResult;
use crate::storage::traits::{BlockStore, StateVersion};
use std::sync::{Mutex, MutexGuard};

static STATE_CHANGE_GUARD: Mutex<()> = Mutex::new(());

pub struct StateChange<'a> {
    pub resource: &'a str,
    pub action: &'a str,
    pub key: &'a str,
    pub content: &'a str,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct VersionClaim {
    pub version: u64,
    #[serde(default)]
    pub previous_hash: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StateVersionError {
    Stale(String),
    AmbiguousKey(String),
}

impl std::fmt::Display for StateVersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale(reason) | Self::AmbiguousKey(reason) => f.write_str(reason),
        }
    }
}

pub fn lock_state_changes() -> MutexGuard<'static, ()> {
    STATE_CHANGE_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

pub fn versioned_message(change: &StateChange, claim: &VersionClaim) -> String {
    format!(
        "goya/{}/{}/v2:{}:{}:{}:{}",
        change.resource,
        change.action,
        change.key,
        claim.version,
        claim.previous_hash,
        change.content
    )
}

fn is_unambiguous_key(key: &str) -> bool {
    let hex = key
        .strip_prefix("did:goya:bio:")
        .or_else(|| key.strip_prefix("did:goya:"))
        .unwrap_or(key);
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resource_key(change: &StateChange) -> String {
    format!("{}/{}", change.resource, change.key)
}

fn retired_key_entry(did: &str, key_id: &str) -> String {
    format!("retired-key/{did}/{key_id}")
}

fn mark(store: &dyn BlockStore, entry: &str) -> StorageResult<()> {
    store.write_state_version(
        entry,
        &StateVersion {
            version: 1,
            head_hash: String::new(),
        },
    )
}

fn is_marked(store: &dyn BlockStore, entry: &str) -> StorageResult<bool> {
    Ok(store.read_state_version(entry)?.version > 0)
}

pub fn retire_key(store: &dyn BlockStore, did: &str, key_id: &str) -> StorageResult<()> {
    mark(store, &retired_key_entry(did, key_id))
}

pub fn is_retired_key(store: &dyn BlockStore, did: &str, key_id: &str) -> StorageResult<bool> {
    is_marked(store, &retired_key_entry(did, key_id))
}

pub fn read_version(
    store: &dyn BlockStore,
    resource: &str,
    key: &str,
) -> StorageResult<StateVersion> {
    store.read_state_version(&format!("{resource}/{key}"))
}

pub fn message_to_sign(
    store: &dyn BlockStore,
    change: &StateChange,
    claim: &VersionClaim,
) -> Result<String, StateVersionError> {
    let stored = |key: &str| {
        store
            .read_state_version(key)
            .map_err(|e| StateVersionError::Stale(format!("reading state version {key}: {e}")))
    };
    if !is_unambiguous_key(change.key) {
        return Err(StateVersionError::AmbiguousKey(format!(
            "{} key {:?} must be hex, optionally after did:goya: or did:goya:bio:",
            change.resource, change.key
        )));
    }
    let current = stored(&resource_key(change))?;
    if claim.version != current.version + 1 || claim.previous_hash != current.head_hash {
        return Err(StateVersionError::Stale(format!(
            "{} {} must sign version {} after head {:?}, got version {} after {:?}",
            change.resource,
            change.key,
            current.version + 1,
            current.head_hash,
            claim.version,
            claim.previous_hash
        )));
    }
    Ok(versioned_message(change, claim))
}

pub fn record_change(
    store: &dyn BlockStore,
    change: &StateChange,
    signed_message: &str,
) -> StorageResult<StateVersion> {
    let key = resource_key(change);
    let head_hash = hex::encode(crate::crypto::hasher::hash_with(
        crate::crypto::hasher::HashAlgorithm::Sha3_256,
        signed_message.as_bytes(),
    ));
    let next = StateVersion {
        version: store.read_state_version(&key)?.version + 1,
        head_hash,
    };
    store.write_state_version(&key, &next)?;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStore;

    const CHANGE: StateChange = StateChange {
        resource: "vault",
        action: "store",
        key: "did:goya:ab12",
        content: "blob",
    };

    fn claim(version: u64, previous_hash: &str) -> VersionClaim {
        VersionClaim {
            version,
            previous_hash: previous_hash.to_string(),
        }
    }

    fn apply(store: &MemoryStore, claim: &VersionClaim) -> Result<StateVersion, StateVersionError> {
        let message = message_to_sign(store, &CHANGE, claim)?;
        Ok(record_change(store, &CHANGE, &message).unwrap())
    }

    #[test]
    fn only_the_next_version_after_the_stored_head_is_accepted() {
        let store = MemoryStore::new();
        let first = apply(&store, &claim(1, "")).unwrap();
        assert_eq!(first.version, 1);
        for stale in [claim(1, ""), claim(0, ""), claim(3, &first.head_hash)] {
            assert!(matches!(
                apply(&store, &stale),
                Err(StateVersionError::Stale(_))
            ));
        }
        let second = apply(&store, &claim(2, &first.head_hash)).unwrap();
        assert_eq!(second.version, 2);
        assert_ne!(second.head_hash, first.head_hash);
    }

    #[test]
    fn a_matching_version_after_another_head_is_refused() {
        let store = MemoryStore::new();
        apply(&store, &claim(1, "")).unwrap();
        assert!(matches!(
            apply(&store, &claim(2, "not-the-head")),
            Err(StateVersionError::Stale(_))
        ));
    }

    #[test]
    fn distinct_changes_never_sign_the_same_text() {
        let head = "a".repeat(64);
        let keys = [
            "did:goya:ab",
            "did:goya:ab:1",
            "did:goya:bio:ab",
            "did:goya:ab:bio",
            "ab",
            "ab:12",
        ];
        let heads = ["", head.as_str()];
        let contents = ["", ":", "1:", ":1", "x:y", &format!("1:{head}:x")];
        let mut signed_by_text = std::collections::HashMap::new();
        for key in keys {
            for version in [1, 12] {
                for previous_hash in heads {
                    for content in contents.iter() {
                        let change = StateChange {
                            key,
                            content,
                            ..CHANGE
                        };
                        let claim = claim(version, previous_hash);
                        let text = versioned_message(&change, &claim);
                        let tuple = (key, version, previous_hash, *content);
                        if let Some(earlier) = signed_by_text.insert(text.clone(), tuple) {
                            let refused = [earlier.0, key]
                                .into_iter()
                                .filter(|candidate| !is_unambiguous_key(candidate))
                                .count();
                            assert!(refused > 0, "{earlier:?} and {tuple:?} both sign {text:?}");
                        }
                    }
                }
            }
        }
        let ambiguous = StateChange {
            key: "did:goya:ab:1",
            ..CHANGE
        };
        assert!(matches!(
            message_to_sign(&MemoryStore::new(), &ambiguous, &claim(1, "")),
            Err(StateVersionError::AmbiguousKey(_))
        ));
    }

    #[test]
    fn the_signed_message_carries_context_version_and_previous_head() {
        assert_eq!(
            versioned_message(&CHANGE, &claim(7, "ab")),
            "goya/vault/store/v2:did:goya:ab12:7:ab:blob"
        );
    }
}
