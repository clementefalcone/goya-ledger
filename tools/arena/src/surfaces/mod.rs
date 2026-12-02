pub mod alias;
pub mod vault;

use crate::dice::Dice;
use crate::oracle::Verdict;
use crate::target::Target;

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
    alias::ATTACKS.iter().chain(vault::ATTACKS.iter()).collect()
}
