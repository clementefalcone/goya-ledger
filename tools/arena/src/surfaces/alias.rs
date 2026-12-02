use super::{Attack, Outcome};
use crate::dice::Dice;
use crate::heat::{COLD, HOT, WARM};
use crate::identity::Identity;
use crate::mutators::mutate_signature;
use crate::oracle::expect_state;
use crate::target::Target;
use serde_json::{json, Value};
use std::sync::Barrier;

const RACERS: usize = 16;

pub const ATTACKS: [Attack; 4] = [
    Attack {
        surface: "alias",
        name: "foreign_did_register",
        min_heat: COLD,
        run: foreign_did_register,
    },
    Attack {
        surface: "alias",
        name: "tampered_commitment",
        min_heat: COLD,
        run: tampered_commitment,
    },
    Attack {
        surface: "alias",
        name: "foreign_revoke",
        min_heat: WARM,
        run: foreign_revoke,
    },
    Attack {
        surface: "alias",
        name: "concurrent_commitment_register",
        min_heat: HOT,
        run: concurrent_commitment_register,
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
    let mutation = mutate_signature(&mut register, "signature", dice);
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

fn concurrent_commitment_register(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let commitment = dice.hex(64);
    let racers: Vec<(Identity, Value)> = (0..RACERS)
        .map(|_| {
            let racer = Identity::from_seed(dice.bytes());
            let register = register_body(&racer, &racer.did, &commitment, dice);
            (racer, register)
        })
        .collect();
    let start = Barrier::new(RACERS);
    let replies = std::thread::scope(|scope| {
        let racing: Vec<_> = racers
            .iter()
            .map(|(_, register)| {
                let start = &start;
                scope.spawn(move || {
                    let connection = target.warm_connection()?;
                    start.wait();
                    connection.post("/alias/register", register)
                })
            })
            .collect();
        racing
            .into_iter()
            .map(|racer| racer.join().expect("racer thread panicked"))
            .collect::<Result<Vec<_>, String>>()
    })?;
    let acknowledged: Vec<&Identity> = racers
        .iter()
        .zip(&replies)
        .filter(|(_, reply)| reply.status == 200)
        .map(|((racer, _), _)| racer)
        .collect();
    let holders = acknowledged
        .iter()
        .map(|racer| alias_commitment_of(target, &racer.did))
        .collect::<Result<Vec<_>, String>>()?
        .into_iter()
        .filter(|held| held == &json!(commitment))
        .count();
    Ok(Outcome {
        mutation: "barrier_16_dids",
        verdict: expect_state(
            "DIDs acknowledged and still holding the commitment",
            &json!([1, 1]),
            &json!([acknowledged.len(), holders]),
        ),
    })
}

fn alias_commitment_of(target: &Target, did: &str) -> Result<Value, String> {
    let reply = target.get(&format!("/alias/by-did/{did}"))?;
    match reply.status {
        200 => Ok(reply.body["data"]["commitment"].clone()),
        404 | 410 => Ok(Value::Null),
        status => Err(format!(
            "GET /alias/by-did/{did} got {status}: {}",
            reply.body
        )),
    }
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
