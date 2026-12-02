use super::{register_identity, Attack, Outcome};
use crate::dice::Dice;
use crate::heat::{COLD, HOT, WARM};
use crate::identity::Identity;
use crate::oracle::expect_state;
use crate::target::{Reply, Target};
use serde_json::{json, Value};

pub const ATTACKS: [Attack; 3] = [
    Attack {
        surface: "login",
        name: "foreign_signature",
        min_heat: COLD,
        run: foreign_signature,
    },
    Attack {
        surface: "login",
        name: "cross_did_challenge",
        min_heat: WARM,
        run: cross_did_challenge,
    },
    Attack {
        surface: "login",
        name: "replayed_login",
        min_heat: HOT,
        run: replayed_login,
    },
];

fn foreign_signature(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    register_identity(target, &victim, None)?;
    let challenge = challenge_for(target, &victim.did)?;
    let attempt = target.post(
        "/identity/auth/verify",
        &login(&attacker, &victim.did, &challenge),
    )?;
    Ok(Outcome {
        mutation: "attacker_key",
        verdict: expect_state(
            "session granted",
            &Value::Null,
            &session_holder(target, attempt)?,
        ),
    })
}

fn cross_did_challenge(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    register_identity(target, &victim, None)?;
    register_identity(target, &attacker, None)?;
    let challenge = challenge_for(target, &attacker.did)?;
    let attempt = target.post(
        "/identity/auth/verify",
        &login(&attacker, &victim.did, &challenge),
    )?;
    Ok(Outcome {
        mutation: "own_challenge_for_victim_did",
        verdict: expect_state(
            "session granted",
            &Value::Null,
            &session_holder(target, attempt)?,
        ),
    })
}

fn replayed_login(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    register_identity(target, &victim, None)?;
    let captured = login(&victim, &victim.did, &challenge_for(target, &victim.did)?);
    let honest = target.post("/identity/auth/verify", &captured)?;
    if session_holder(target, honest)? != json!(victim.did) {
        return Err(format!(
            "honest login of {} did not yield a redeemable session",
            victim.did
        ));
    }
    let replay = target.post("/identity/auth/verify", &captured)?;
    Ok(Outcome {
        mutation: "replay_spent_challenge",
        verdict: expect_state(
            "session granted",
            &Value::Null,
            &session_holder(target, replay)?,
        ),
    })
}

fn challenge_for(target: &Target, did: &str) -> Result<String, String> {
    let reply = target
        .post("/identity/auth/challenge", &json!({ "did": did }))?
        .require(200, "login challenge")?;
    reply.body["data"]["challenge"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| {
            format!(
                "login challenge for {did} carried no challenge: {}",
                reply.body
            )
        })
}

fn login(signer: &Identity, did: &str, challenge: &str) -> Value {
    json!({ "did": did, "challenge": challenge, "signature": signer.sign(challenge) })
}

fn session_holder(target: &Target, attempt: Reply) -> Result<Value, String> {
    let Some(token) = attempt.body["data"]["session_token"].as_str() else {
        return Ok(Value::Null);
    };
    let redeemed = target.post(
        "/identity/auth/session/redeem",
        &json!({ "session_token": token }),
    )?;
    match redeemed.status {
        200 => Ok(redeemed.body["data"]["did"].clone()),
        status => Ok(json!(format!(
            "session token minted, redeem answered {status}"
        ))),
    }
}
