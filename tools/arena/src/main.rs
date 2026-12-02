mod dice;
mod identity;
mod mutators;
mod oracle;
mod surfaces;
mod target;

use dice::Dice;
use oracle::Verdict;
use std::collections::BTreeMap;
use std::process::ExitCode;
use target::Target;

const USAGE: &str =
    "usage: goya-arena run --target <lab-node-api-url> [--seed N] [--attacks N] [--only <attack>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::from(1),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<usize, String> {
    if args.first().map(String::as_str) != Some("run") {
        return Err(USAGE.to_string());
    }
    let target = Target::lab(flag(args, "--target").ok_or(USAGE)?)?;
    let seed = parse_flag(args, "--seed", 0)?;
    let attacks = parse_flag(args, "--attacks", 100)?;
    let catalog: Vec<_> = surfaces::catalog()
        .into_iter()
        .filter(|attack| flag(args, "--only").is_none_or(|only| only == attack.name))
        .collect();
    if catalog.is_empty() {
        return Err(format!("no attack named {:?}", flag(args, "--only")));
    }
    let mut dice = Dice::new(seed);
    let mut breaches = BTreeMap::<String, usize>::new();
    println!(
        "seed {seed} · {attacks} attacks · {} in catalog",
        catalog.len()
    );
    for round in 1..=attacks {
        let attack = catalog[dice.below(catalog.len())];
        let label = format!("{}/{}", attack.surface, attack.name);
        let outcome = (attack.run)(&target, &mut dice)
            .map_err(|error| format!("round {round} {label} could not run: {error}"))?;
        match outcome.verdict {
            Verdict::Held => println!("{round:>4} held    {label} [{}]", outcome.mutation),
            Verdict::Breach(detail) => {
                println!("{round:>4} BREACH  {label} [{}] {detail}", outcome.mutation);
                *breaches
                    .entry(format!("{label} [{}]", outcome.mutation))
                    .or_default() += 1;
            }
        }
    }
    let total: usize = breaches.values().sum();
    println!("\n{} held · {total} breaches", attacks as usize - total);
    breaches
        .iter()
        .for_each(|(attack, count)| println!("  {count:>3}× {attack}"));
    Ok(total)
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
