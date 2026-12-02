use super::identity_registration;
use crate::dice::Dice;
use crate::identity::Identity;
use crate::oracle::{expect_state, Verdict};
use crate::target::Target;
use serde_json::{json, Value};
use std::process::Command;
use std::sync::Barrier;
use std::time::{Duration, Instant};

const REPLICATION_TIMEOUT: Duration = Duration::from_secs(50);
const REPLICATION_POLL: Duration = Duration::from_millis(1500);

pub struct MeshVerdict {
    pub attack: &'static str,
    pub node: String,
    pub verdict: Verdict,
}

pub fn attack_mesh(nodes: &[Target], dice: &mut Dice) -> Result<Vec<MeshVerdict>, String> {
    let committed = Identity::from_seed(dice.bytes());
    let registration = identity_registration(&committed, None);
    let mut verdicts = vec![read_consistency(nodes, &committed, &registration)?];
    verdicts.extend(cross_node_replay(&nodes[1..], &registration)?);
    verdicts.push(concurrent_double_register(
        nodes,
        &Identity::from_seed(dice.bytes()),
    )?);
    verdicts.push(liveness_under_fault(
        nodes,
        &Identity::from_seed(dice.bytes()),
    )?);
    Ok(verdicts)
}

fn read_consistency(
    nodes: &[Target],
    owner: &Identity,
    registration: &Value,
) -> Result<MeshVerdict, String> {
    nodes[0]
        .post("/store/identities", registration)?
        .require(201, "registration on the first node")?;
    Ok(MeshVerdict {
        attack: "read_consistency",
        node: "all".to_string(),
        verdict: expect_state(
            "public keys read back from every node",
            &json!([owner.public_key]),
            &replicated_keys(nodes, &owner.did)?,
        ),
    })
}

fn cross_node_replay(peers: &[Target], registration: &Value) -> Result<Vec<MeshVerdict>, String> {
    peers
        .iter()
        .map(|peer| {
            let reply = peer.post("/store/identities", registration)?;
            Ok(MeshVerdict {
                attack: "cross_node_replay",
                node: peer.base_url().to_string(),
                verdict: expect_state("replayed registration", &json!(409), &json!(reply.status)),
            })
        })
        .collect()
}

fn concurrent_double_register(nodes: &[Target], owner: &Identity) -> Result<MeshVerdict, String> {
    let registration = identity_registration(owner, None);
    let start = Barrier::new(nodes.len());
    std::thread::scope(|scope| {
        let racing: Vec<_> = nodes
            .iter()
            .map(|node| {
                let (start, registration) = (&start, &registration);
                scope.spawn(move || {
                    let connection = node.warm_connection()?;
                    start.wait();
                    connection.post("/store/identities", registration)
                })
            })
            .collect();
        racing
            .into_iter()
            .map(|racer| racer.join().expect("racer thread panicked"))
            .collect::<Result<Vec<_>, String>>()
    })?;
    Ok(MeshVerdict {
        attack: "concurrent_double_register",
        node: "all".to_string(),
        verdict: expect_state(
            "public keys read back from every node",
            &json!([owner.public_key]),
            &replicated_keys(nodes, &owner.did)?,
        ),
    })
}

fn liveness_under_fault(nodes: &[Target], owner: &Identity) -> Result<MeshVerdict, String> {
    let (victim, survivors) = nodes.split_last().expect("the mesh has nodes");
    stop_local_node(victim)?;
    std::thread::sleep(Duration::from_secs(2));
    survivors[0]
        .post("/store/identities", &identity_registration(owner, None))?
        .require(201, "registration with one validator down")?;
    Ok(MeshVerdict {
        attack: "liveness_under_fault",
        node: format!("-{}", victim.base_url()),
        verdict: expect_state(
            "public keys read back from the surviving nodes",
            &json!([owner.public_key]),
            &replicated_keys(survivors, &owner.did)?,
        ),
    })
}

fn replicated_keys(nodes: &[Target], did: &str) -> Result<Value, String> {
    let deadline = Instant::now() + REPLICATION_TIMEOUT;
    loop {
        let keys = nodes
            .iter()
            .map(|node| {
                let reply = node.get(&format!("/store/identities/{did}"))?;
                Ok((reply.status == 200).then(|| reply.body["data"]["public_key"].clone()))
            })
            .collect::<Result<Vec<_>, String>>()?;
        if keys.iter().all(Option::is_some) {
            let mut distinct: Vec<Value> = keys.into_iter().flatten().collect();
            distinct.dedup();
            return Ok(json!(distinct));
        }
        if Instant::now() > deadline {
            return Ok(json!(format!(
                "{did} not on every node after {REPLICATION_TIMEOUT:?}"
            )));
        }
        std::thread::sleep(REPLICATION_POLL);
    }
}

fn stop_local_node(node: &Target) -> Result<(), String> {
    let port = node.local_port().ok_or_else(|| {
        format!(
            "refusing to stop {}: only nodes on this machine can be stopped",
            node.base_url()
        )
    })?;
    let listening = Command::new("lsof")
        .args(["-ti", &format!("tcp:{port}"), "-sTCP:LISTEN"])
        .output()
        .map_err(|error| format!("lsof could not start: {error}"))?;
    let pids = String::from_utf8_lossy(&listening.stdout);
    let pid = pids
        .lines()
        .next()
        .ok_or_else(|| format!("no process listens on port {port}"))?;
    let stopped = Command::new("kill")
        .arg(pid)
        .status()
        .map_err(|error| format!("kill {pid} could not start: {error}"))?;
    if !stopped.success() {
        return Err(format!("kill {pid} (port {port}) failed"));
    }
    Ok(())
}
