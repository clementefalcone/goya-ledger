use super::{register_identity, Attack, Outcome};
use crate::dice::Dice;
use crate::heat::{COLD, WARM};
use crate::identity::Identity;
use crate::mutators::mutate_signature;
use crate::oracle::expect_state;
use crate::target::Target;
use serde_json::{json, Value};

pub const ATTACKS: [Attack; 3] = [
    Attack {
        surface: "credentials",
        name: "forged_issuer",
        min_heat: COLD,
        run: forged_issuer,
    },
    Attack {
        surface: "credentials",
        name: "tampered_subject",
        min_heat: COLD,
        run: tampered_subject,
    },
    Attack {
        surface: "credentials",
        name: "foreign_revoke",
        min_heat: WARM,
        run: foreign_revoke,
    },
];

fn forged_issuer(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let issuer = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    register_identity(target, &issuer, None)?;
    let mut credential = signed_credential(&attacker, &dice.hex(32), &attacker.did, dice);
    credential["issuer_did"] = json!(issuer.did);
    credential["signature"] = json!(attacker.sign(&issue_message(&credential)));
    let id = credential["id"]
        .as_str()
        .expect("credential has an id")
        .to_string();
    target.post("/store/credentials", &credential)?;
    Ok(Outcome {
        mutation: "attacker_key_claims_issuer",
        verdict: expect_state("credential", &Value::Null, &read_credential(target, &id)?),
    })
}

fn tampered_subject(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let issuer = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    register_identity(target, &issuer, None)?;
    let mut credential = signed_credential(&issuer, &dice.hex(32), &dice.hex(32), dice);
    credential["subject_did"] = json!(attacker.did);
    let mutation = mutate_signature(&mut credential, "signature", dice);
    let id = credential["id"]
        .as_str()
        .expect("credential has an id")
        .to_string();
    target.post("/store/credentials", &credential)?;
    Ok(Outcome {
        mutation,
        verdict: expect_state("credential", &Value::Null, &read_credential(target, &id)?),
    })
}

fn foreign_revoke(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let issuer = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    register_identity(target, &issuer, None)?;
    let id = dice.hex(32);
    let credential = signed_credential(&issuer, &id, &dice.hex(32), dice);
    target
        .post("/store/credentials", &credential)?
        .require(201, "issuer credential")?;
    let revoked_at = 1_700_000_000 + dice.below(100_000_000) as u64;
    let revoke = json!({
        "revoked_at": revoked_at,
        "issuer_public_key": attacker.public_key,
        "signature": attacker.sign(&format!("credential:revoke:{id}:{revoked_at}")),
    });
    target.post(&format!("/store/credentials/{id}/revoke"), &revoke)?;
    Ok(Outcome {
        mutation: "attacker_key",
        verdict: expect_state(
            "credential revoked_at",
            &Value::Null,
            &read_credential(target, &id)?["revoked_at"],
        ),
    })
}

fn signed_credential(issuer: &Identity, id: &str, subject_did: &str, dice: &mut Dice) -> Value {
    let mut credential = json!({
        "id": id,
        "issuer_did": issuer.did,
        "subject_did": subject_did,
        "cred_type": "ArenaCredential",
        "issued_at": 1_800_000_000u64,
        "expires_at": 1_900_000_000u64,
        "revoked_at": null,
        "status": "active",
        "claims_commitment": dice.hex(64),
        "issuer_public_key": issuer.public_key,
    });
    credential["signature"] = json!(issuer.sign(&issue_message(&credential)));
    credential
}

fn issue_message(credential: &Value) -> String {
    let field = |name: &str| match &credential[name] {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    format!(
        "credential:issue:{}:{}:{}:{}:{}:{}:{}",
        field("id"),
        field("issuer_did"),
        field("subject_did"),
        field("cred_type"),
        field("issued_at"),
        field("expires_at"),
        field("claims_commitment"),
    )
}

fn read_credential(target: &Target, id: &str) -> Result<Value, String> {
    let reply = target.get(&format!("/store/credentials/{id}"))?;
    match reply.status {
        200 => Ok(reply.body["data"].clone()),
        404 => Ok(Value::Null),
        status => Err(format!(
            "GET /store/credentials/{id} got {status}: {}",
            reply.body
        )),
    }
}
