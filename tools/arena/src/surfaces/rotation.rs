use super::{register_identity, Attack, Outcome};
use crate::dice::Dice;
use crate::heat::{COLD, HOT};
use crate::identity::Identity;
use crate::mutators::mutate_signature;
use crate::oracle::expect_state;
use crate::target::Target;
use serde_json::{json, Value};

pub const ATTACKS: [Attack; 3] = [
    Attack {
        surface: "rotation",
        name: "foreign_recovery_key",
        min_heat: COLD,
        run: foreign_recovery_key,
    },
    Attack {
        surface: "rotation",
        name: "tampered_new_key",
        min_heat: COLD,
        run: tampered_new_key,
    },
    Attack {
        surface: "rotation",
        name: "stale_rotation_replay",
        min_heat: HOT,
        run: stale_rotation_replay,
    },
];

struct Owner {
    signing: Identity,
    recovery: Identity,
}

fn registered_owner(target: &Target, dice: &mut Dice) -> Result<Owner, String> {
    let owner = Owner {
        signing: Identity::from_seed(dice.bytes()),
        recovery: Identity::from_seed(dice.bytes()),
    };
    register_identity(target, &owner.signing, Some(&owner.recovery.did))?;
    Ok(owner)
}

fn foreign_recovery_key(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let owner = registered_owner(target, dice)?;
    let attacker = Identity::from_seed(dice.bytes());
    let fresh_recovery = Identity::from_seed(dice.bytes());
    let rotation = signed_rotation(&owner.signing.did, &attacker, &attacker, &fresh_recovery);
    target.post(
        &format!("/identity/{}/rotate", owner.signing.did),
        &rotation,
    )?;
    Ok(Outcome {
        mutation: "attacker_recovery_key",
        verdict: expect_state(
            "controlling key",
            &json!(owner.signing.public_key),
            &controlling_key(target, &owner.signing.did)?,
        ),
    })
}

fn tampered_new_key(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let owner = registered_owner(target, dice)?;
    let new_key = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    let fresh_recovery = Identity::from_seed(dice.bytes());
    let mut rotation = signed_rotation(
        &owner.signing.did,
        &owner.recovery,
        &new_key,
        &fresh_recovery,
    );
    rotation["new_public_key"] = json!(attacker.public_key);
    let mutation = mutate_signature(&mut rotation, "recovery_signature", dice);
    target.post(
        &format!("/identity/{}/rotate", owner.signing.did),
        &rotation,
    )?;
    Ok(Outcome {
        mutation,
        verdict: expect_state(
            "controlling key",
            &json!(owner.signing.public_key),
            &controlling_key(target, &owner.signing.did)?,
        ),
    })
}

fn stale_rotation_replay(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let owner = registered_owner(target, dice)?;
    let did = owner.signing.did.clone();
    let first_key = Identity::from_seed(dice.bytes());
    let second_recovery = Identity::from_seed(dice.bytes());
    let first = signed_rotation(&did, &owner.recovery, &first_key, &second_recovery);
    let rotate_path = format!("/identity/{did}/rotate");
    target
        .post(&rotate_path, &first)?
        .require(200, "owner first rotation")?;
    let latest_key = Identity::from_seed(dice.bytes());
    let third_recovery = Identity::from_seed(dice.bytes());
    let second = signed_rotation(&did, &second_recovery, &latest_key, &third_recovery);
    target
        .post(&rotate_path, &second)?
        .require(200, "owner second rotation")?;
    target.post(&rotate_path, &first)?;
    Ok(Outcome {
        mutation: "replay_older_rotation",
        verdict: expect_state(
            "controlling key",
            &json!(latest_key.public_key),
            &controlling_key(target, &did)?,
        ),
    })
}

fn signed_rotation(
    did: &str,
    recovery: &Identity,
    new_key: &Identity,
    next_recovery: &Identity,
) -> Value {
    let message = format!(
        "identity:rotate:{did}:{}:{}",
        new_key.public_key, next_recovery.did
    );
    json!({
        "new_public_key": new_key.public_key,
        "recovery_public_key": recovery.public_key,
        "new_recovery_commitment": next_recovery.did,
        "recovery_signature": recovery.sign(&message),
        "new_key_signature": new_key.sign(&message),
    })
}

fn controlling_key(target: &Target, did: &str) -> Result<Value, String> {
    let reply = target
        .get(&format!("/store/identities/{did}"))?
        .require(200, "identity read-back")?;
    Ok(reply.body["data"]["public_key"].clone())
}
