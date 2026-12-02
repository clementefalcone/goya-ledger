pub mod alias;
pub mod consensus;
pub mod credentials;
pub mod login;
pub mod rotation;
pub mod vault;

use crate::dice::Dice;
use crate::identity::Identity;
use crate::oracle::Verdict;
use crate::target::Target;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Attack {
    pub surface: &'static str,
    pub name: &'static str,
    pub min_heat: f64,
    pub run: fn(&Target, &mut Dice) -> Result<Outcome, String>,
}

pub struct Outcome {
    pub mutation: &'static str,
    pub verdict: Verdict,
}

pub fn catalog() -> Vec<&'static Attack> {
    [
        alias::ATTACKS.as_slice(),
        vault::ATTACKS.as_slice(),
        credentials::ATTACKS.as_slice(),
        rotation::ATTACKS.as_slice(),
        login::ATTACKS.as_slice(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn register_identity(
    target: &Target,
    owner: &Identity,
    recovery_commitment: Option<&str>,
) -> Result<(), String> {
    target
        .post(
            "/store/identities",
            &identity_registration(owner, recovery_commitment),
        )?
        .require(201, "identity registration")?;
    Ok(())
}

pub fn identity_registration(owner: &Identity, recovery_commitment: Option<&str>) -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after 1970")
        .as_secs();
    let message = match recovery_commitment {
        Some(commitment) => format!("identity:register:{}:{commitment}", owner.did),
        None => format!("identity:register:{}", owner.did),
    };
    let mut record = json!({
        "did": owner.did,
        "public_key": owner.public_key,
        "signature_algorithm": "MlDsa65",
        "created_at": now,
        "updated_at": now,
        "status": "active",
        "signature": owner.sign(&message),
    });
    if let Some(commitment) = recovery_commitment {
        record["recovery_commitment"] = json!(commitment);
    }
    record
}
