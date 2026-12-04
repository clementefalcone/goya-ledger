mod console;
mod dice;
mod findings;
mod heat;
mod identity;
mod mutators;
mod oracle;
mod propose;
mod repair;
mod scenario;
mod surfaces;
mod target;

use dice::Dice;
use findings::{Findings, Sighting};
use heat::heat_at;
use oracle::Verdict;
use serde_json::{json, Value};
use std::process::ExitCode;
use surfaces::{Attack, Outcome};
use target::Target;

const USAGE: &str = "usage:
  goya-arena run    --target <lab-node-api-url> [--seed N] [--attacks N] [--only <surface/attack>] [--report <path>] [--console <file.html>]
  goya-arena replay --target <lab-node-api-url> --seed N --round N [--only <surface/attack>]
  goya-arena repair --finding <surface/attack>
  goya-arena consensus --nodes <url>,<url>,<url>,<url> [--seed N]
  goya-arena propose  --persona <name> --out <file.json> [--count N] [--max-tokens N] [--model id]
  goya-arena scenario --target <lab-node-api-url> --file <file.json> [--seed N]
  goya-arena sweep    --target <lab-node-api-url> --file <file.json> [--seed N]
  goya-arena did      --seed <64-hex>";

type Command = fn(&[String]) -> Result<usize, String>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let commands: [(&str, Command); 8] = [
        ("run", run),
        ("replay", replay),
        ("repair", repair),
        ("consensus", consensus),
        ("propose", propose),
        ("scenario", scenario),
        ("sweep", sweep),
        ("did", did),
    ];
    let command = commands
        .iter()
        .find(|(name, _)| args.first().map(String::as_str) == Some(*name));
    match command.map(|(_, execute)| execute(&args)) {
        Some(Ok(0)) => ExitCode::SUCCESS,
        Some(Ok(_)) => ExitCode::from(1),
        Some(Err(error)) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

struct Campaign {
    target: Target,
    seed: u64,
    only: Option<String>,
    catalog: Vec<&'static Attack>,
}

impl Campaign {
    fn from_args(args: &[String]) -> Result<Self, String> {
        let only = flag(args, "--only").map(str::to_string);
        let catalog: Vec<_> = surfaces::catalog()
            .into_iter()
            .filter(|attack| {
                only.as_deref()
                    .is_none_or(|only| only == format!("{}/{}", attack.surface, attack.name))
            })
            .collect();
        if catalog.is_empty() {
            return Err(format!("no attack named {only:?}"));
        }
        Ok(Self {
            target: Target::lab(flag(args, "--target").ok_or(USAGE)?)?,
            seed: parse_flag(args, "--seed", 0)?,
            only,
            catalog,
        })
    }

    fn play(&self, round: u64, findings: &mut Findings) -> Result<Value, String> {
        let heat = heat_at(round);
        let eligible: Vec<_> = self
            .catalog
            .iter()
            .filter(|attack| self.only.is_some() || attack.min_heat <= heat.intensity)
            .collect();
        let mut dice = Dice::new(self.seed, round);
        let attack = eligible[dice.below(eligible.len())];
        let label = format!("{}/{}", attack.surface, attack.name);
        let Outcome { mutation, verdict } = (attack.run)(&self.target, &mut dice)
            .map_err(|error| format!("round {round} {label} could not run: {error}"))?;
        let prefix = format!("{round:>4} ola {:>2} · {:.2}", heat.wave, heat.intensity);
        let event = json!({
            "round": round,
            "wave": heat.wave,
            "heat": heat.intensity,
            "surface": attack.surface,
            "attack": attack.name,
            "mutation": mutation,
        });
        match verdict {
            Verdict::Held => {
                println!("{prefix} held    {label} [{mutation}]");
                Ok(json!({ "breach": false, "detail": "", "event": event }))
            }
            Verdict::Breach(detail) => {
                println!("{prefix} BREACH  {label} [{mutation}] {detail}");
                let event = json!({ "breach": true, "detail": detail, "event": event });
                findings.record(
                    &label,
                    Sighting {
                        round,
                        intensity: heat.intensity,
                        mutation,
                        detail,
                    },
                );
                Ok(event)
            }
        }
    }

    fn replay_command(&self, round: u64) -> String {
        let only = self
            .only
            .as_ref()
            .map_or(String::new(), |only| format!(" --only {only}"));
        format!(
            "goya-arena replay --target <lab> --seed {} --round {round}{only}",
            self.seed
        )
    }
}

fn run(args: &[String]) -> Result<usize, String> {
    let campaign = Campaign::from_args(args)?;
    let attacks = parse_flag(args, "--attacks", 100)?;
    let report_path = flag(args, "--report").unwrap_or("arena-findings.md");
    let mut findings = Findings::default();
    println!(
        "seed {} · {attacks} attacks · {} in catalog",
        campaign.seed,
        campaign.catalog.len()
    );
    let events = (1..=attacks)
        .map(|round| campaign.play(round, &mut findings))
        .collect::<Result<Vec<_>, String>>()?;
    let breaches = events
        .iter()
        .filter(|event| event["breach"] == true)
        .count();
    let header = format!(
        "Semilla {} · {attacks} ataques · {} brechas en {} hallazgos distintos.",
        campaign.seed,
        breaches,
        findings.len()
    );
    std::fs::write(
        report_path,
        findings.report(&header, &|round| campaign.replay_command(round)),
    )
    .map_err(|error| format!("could not write the report to {report_path}: {error}"))?;
    println!("\n{header}\nreport -> {report_path}");
    if let Some(console_path) = flag(args, "--console") {
        let campaign_data = json!({
            "seed": campaign.seed,
            "attacks": attacks,
            "events": events,
            "findings": findings.summaries(&|round| campaign.replay_command(round)),
        });
        console::write_console(console_path, &campaign_data)?;
        println!("console -> {console_path}");
    }
    Ok(findings.len())
}

fn replay(args: &[String]) -> Result<usize, String> {
    let campaign = Campaign::from_args(args)?;
    let round = flag(args, "--round")
        .ok_or(USAGE)?
        .parse()
        .map_err(|_| "--round expects a whole number".to_string())?;
    let mut findings = Findings::default();
    campaign.play(round, &mut findings)?;
    Ok(findings.len())
}

fn repair(args: &[String]) -> Result<usize, String> {
    println!("{}", repair::repair(flag(args, "--finding").ok_or(USAGE)?)?);
    Ok(0)
}

fn consensus(args: &[String]) -> Result<usize, String> {
    let nodes = flag(args, "--nodes")
        .ok_or(USAGE)?
        .split(',')
        .map(Target::lab)
        .collect::<Result<Vec<_>, String>>()?;
    if nodes.len() < 4 {
        return Err(format!("a BFT mesh needs 4 nodes, got {}", nodes.len()));
    }
    let mut dice = Dice::new(parse_flag(args, "--seed", 0)?, 0);
    let verdicts = surfaces::consensus::attack_mesh(&nodes, &mut dice)?;
    let breaches = verdicts
        .iter()
        .filter(|mesh| match &mesh.verdict {
            Verdict::Held => {
                println!("held    {} :: {}", mesh.attack, mesh.node);
                false
            }
            Verdict::Breach(detail) => {
                println!("BREACH  {} :: {} :: {detail}", mesh.attack, mesh.node);
                true
            }
        })
        .count();
    println!("\n{}/{} held", verdicts.len() - breaches, verdicts.len());
    Ok(breaches)
}

fn propose(args: &[String]) -> Result<usize, String> {
    let out = flag(args, "--out").ok_or(USAGE)?;
    let proposal = propose::Proposal {
        model: flag(args, "--model")
            .unwrap_or(propose::default_model())
            .to_string(),
        max_tokens: parse_flag(args, "--max-tokens", 4000)?,
        count: parse_flag(args, "--count", 3)?,
        persona: flag(args, "--persona").ok_or(USAGE)?.to_string(),
        known_attacks: surfaces::catalog()
            .iter()
            .map(|attack| format!("{}/{}", attack.surface, attack.name))
            .collect(),
    };
    let (scenarios, spend) = propose::propose(&proposal)?;
    std::fs::write(out, scenarios).map_err(|error| format!("could not write {out}: {error}"))?;
    println!("{spend}\nscenarios -> {out} (review them, then run: goya-arena scenario --target <lab> --file {out})");
    Ok(0)
}

fn scenario(args: &[String]) -> Result<usize, String> {
    let target = Target::lab(flag(args, "--target").ok_or(USAGE)?)?;
    let file = flag(args, "--file").ok_or(USAGE)?;
    let text =
        std::fs::read_to_string(file).map_err(|error| format!("could not read {file}: {error}"))?;
    let seed = parse_flag(args, "--seed", 0)?;
    let mut breaches = 0;
    for (index, scenario) in scenario::parse_scenarios(&text)?.iter().enumerate() {
        match scenario.judge(&target, seed, index as u64) {
            Ok(Verdict::Held) => println!("held    {} [{}]", scenario.name, scenario.persona),
            Ok(Verdict::Breach(detail)) => {
                breaches += 1;
                println!("BREACH  {} [{}] {detail}", scenario.name, scenario.persona);
            }
            Err(error) => println!("INVALID {} {error}", scenario.name),
        }
    }
    Ok(breaches)
}

fn sweep(args: &[String]) -> Result<usize, String> {
    let target = Target::lab(flag(args, "--target").ok_or(USAGE)?)?;
    let file = flag(args, "--file").ok_or(USAGE)?;
    let text =
        std::fs::read_to_string(file).map_err(|error| format!("could not read {file}: {error}"))?;
    let seed = parse_flag(args, "--seed", 0)?;
    let mut breaches = 0;
    for (index, sweep) in scenario::parse_scenarios(&text)?.iter().enumerate() {
        let covers = sweep.covers.join(", ");
        let replays = match sweep.sweep(&target, seed, index as u64) {
            Ok(replays) => replays,
            Err(error) => {
                breaches += 1;
                println!("INVALID {} [{covers}] {error}", sweep.name);
                continue;
            }
        };
        for replay in replays {
            match replay.verdict {
                Verdict::Held => println!(
                    "held    {} [{covers}] replay of step {} {}",
                    sweep.name, replay.step, replay.path
                ),
                Verdict::Breach(detail) => {
                    breaches += 1;
                    println!(
                        "BREACH  {} [{covers}] replay of step {} {} {detail}",
                        sweep.name, replay.step, replay.path
                    );
                }
            }
        }
    }
    Ok(breaches)
}

fn did(args: &[String]) -> Result<usize, String> {
    let seed = flag(args, "--seed").ok_or(USAGE)?;
    println!("{}", identity::Identity::from_hex_seed(seed)?.did);
    Ok(0)
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter()
        .position(|arg| arg == name)
        .and_then(|index| args.get(index + 1))
        .map(String::as_str)
}

fn parse_flag(args: &[String], name: &str, default: u64) -> Result<u64, String> {
    flag(args, name).map_or(Ok(default), |value| {
        value
            .parse()
            .map_err(|_| format!("{name} expects a whole number, got {value:?}"))
    })
}
