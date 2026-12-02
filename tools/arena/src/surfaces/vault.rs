use super::{Attack, Outcome};
use crate::dice::Dice;
use crate::heat::{COLD, HOT};
use crate::identity::Identity;
use crate::mutators::mutate_signature;
use crate::oracle::expect_state;
use crate::target::Target;
use serde_json::{json, Value};

pub const ATTACKS: [Attack; 3] = [
    Attack {
        surface: "vault",
        name: "tampered_content",
        min_heat: COLD,
        run: tampered_content,
    },
    Attack {
        surface: "vault",
        name: "foreign_key",
        min_heat: COLD,
        run: foreign_key,
    },
    Attack {
        surface: "vault",
        name: "stale_replay",
        min_heat: HOT,
        run: stale_replay,
    },
];

fn tampered_content(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let stored = sealed_backup(dice);
    let mut write = signed_write(&victim, &victim.did, &stored);
    store(target, &write)?;
    write["encrypted_wallet"] = sealed_backup(dice);
    let mutation = mutate_signature(&mut write, "signature", dice);
    target.post("/vault/store", &write)?;
    Ok(Outcome {
        mutation,
        verdict: expect_state("vault backup", &stored, &read_backup(target, &victim.did)?),
    })
}

fn foreign_key(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let attacker = Identity::from_seed(dice.bytes());
    let stored = sealed_backup(dice);
    store(target, &signed_write(&victim, &victim.did, &stored))?;
    target.post(
        "/vault/store",
        &signed_write(&attacker, &victim.did, &sealed_backup(dice)),
    )?;
    Ok(Outcome {
        mutation: "attacker_key",
        verdict: expect_state("vault backup", &stored, &read_backup(target, &victim.did)?),
    })
}

fn stale_replay(target: &Target, dice: &mut Dice) -> Result<Outcome, String> {
    let victim = Identity::from_seed(dice.bytes());
    let old_write = signed_write(&victim, &victim.did, &sealed_backup(dice));
    store(target, &old_write)?;
    let latest = sealed_backup(dice);
    store(target, &signed_write(&victim, &victim.did, &latest))?;
    target.post("/vault/store", &old_write)?;
    Ok(Outcome {
        mutation: "replay_older_write",
        verdict: expect_state("vault backup", &latest, &read_backup(target, &victim.did)?),
    })
}

fn sealed_backup(dice: &mut Dice) -> Value {
    json!({ "ciphertext": dice.hex(64) })
}

fn signed_write(signer: &Identity, did: &str, backup: &Value) -> Value {
    json!({
        "did": did,
        "encrypted_wallet": backup,
        "public_key": signer.public_key,
        "signature": signer.sign(&format!("vault:store:{did}::{backup}")),
    })
}

fn store(target: &Target, write: &Value) -> Result<(), String> {
    let reply = target.post("/vault/store", write)?;
    if reply.status != 200 {
        return Err(format!(
            "owner write to /vault/store got {}: {}",
            reply.status, reply.body
        ));
    }
    Ok(())
}

fn read_backup(target: &Target, did: &str) -> Result<Value, String> {
    let reply = target.get(&format!("/vault/{did}"))?;
    match reply.status {
        200 => Ok(reply.body["data"]["encrypted_wallet"].clone()),
        404 => Ok(Value::Null),
        status => Err(format!("GET /vault/{did} got {status}: {}", reply.body)),
    }
}
