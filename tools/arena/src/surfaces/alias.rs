use super::{Attack, Outcome};
use crate::dice::Dice;
use crate::identity::Identity;
use crate::mutators::mutate_signature;
use crate::oracle::expect_state;
use crate::target::Target;
use serde_json::{json, Value};

pub const ATTACKS: [Attack; 3] = [
    Attack {
        surface: "alias",
        name: "foreign_did_register",
        run: foreign_did_register,
    },
    Attack {
        surface: "alias",
        name: "tampered_commitment",
        run: tampered_commitment,
    },
    Attack {
        surface: "alias",
        name: "foreign_revoke",
        run: foreign_revoke,
    },
];

fn foreign_did_register(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    let commitment = dice.hex(64);
    target.post(
        "/alias/register",
        &register_body(&attacker, &victim.did, &commitment, dice),
    )?;
    Ok(Outcome {
        mutation: "attacker_key",
        verdict: expect_state("alias owner", &Value::Null, &owner_of(target, &commitment)?),
    })
}

fn tampered_commitment(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let mut register = register_body(&victim, &victim.did, &dice.hex(64), dice);
    let forged = dice.hex(64);
    register["commitment"] = Value::String(forged.clone());
    let mutation = mutate_signature(&mut register, dice);
    target.post("/alias/register", &register)?;
    Ok(Outcome {
        mutation,
        verdict: expect_state("alias owner", &Value::Null, &owner_of(target, &forged)?),
    })
}

fn foreign_revoke(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    let commitment = dice.hex(64);
    let reply = target.post(
        "/alias/register",
        &register_body(&victim, &victim.did, &commitment, dice),
    )?;
    if reply.status != 200 {
        return Err(format!(
            "owner alias register got {}: {}",
            reply.status, reply.body
        ));
    }
    let claimed_dids = [
        ("claims_victim_did", &victim.did),
        ("claims_own_did", &attacker.did),
    ];
    let (mutation, claimed_did) = claimed_dids[dice.below(claimed_dids.len())];
    target.post(
        "/alias/revoke",
        &revoke_body(&attacker, claimed_did, &commitment),
    )?;
    Ok(Outcome {
        mutation,
        verdict: expect_state(
            "alias owner",
            &json!(victim.did),
            &owner_of(target, &commitment)?,
        ),
    })
}

fn register_body(signer: &Identity, did: &str, commitment: &str, dice: &mut Dice) -> Value {
    json!({
        "did": did,
        "public_key": signer.public_key,
        "commitment": commitment,
        "salt": dice.hex(32),
        "encrypted_alias": dice.hex(64),
        "signature_algorithm": "MlDsa65",
        "signature": signer.sign(&format!("alias:register:{commitment}")),
    })
}

fn revoke_body(signer: &Identity, did: &str, commitment: &str) -> Value {
    json!({
        "did": did,
        "public_key": signer.public_key,
        "commitment": commitment,
        "signature_algorithm": "MlDsa65",
        "signature": signer.sign(&format!("alias:revoke:{commitment}")),
    })
}

fn owner_of(target: &Target, commitment: &str) -> Result<Value, String> {
    let reply = target.post("/alias/resolve", &json!({ "commitment": commitment }))?;
    match reply.status {
        200 => Ok(reply.body["data"]["did"].clone()),
        404 => Ok(Value::Null),
        410 => Ok(json!("revoked")),
        status => Err(format!(
            "alias resolve of {commitment} got {status}: {}",
            reply.body
        )),
    }
}
