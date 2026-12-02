use sha3::{Digest, Sha3_256};

pub struct Dice {
    seed: u64,
    round: u64,
    rolls: u64,
}

impl Dice {
    pub fn new(seed: u64, round: u64) -> Self {
        Self {
            seed,
            round,
            rolls: 0,
        }
    }

    pub fn bytes(&mut self) -> [u8; 32] {
        self.rolls += 1;
        Sha3_256::new()
            .chain_update(self.seed.to_be_bytes())
            .chain_update(self.round.to_be_bytes())
            .chain_update(self.rolls.to_be_bytes())
            .finalize()
            .into()
    }

    pub fn below(&mut self, bound: usize) -> usize {
        let roll = u64::from_be_bytes(self.bytes()[..8].try_into().expect("digest is 32 bytes"));
        (roll % bound as u64) as usize
    }

    pub fn hex(&mut self, length: usize) -> String {
        hex::encode(self.bytes())[..length].to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::Dice;

    #[test]
    fn same_seed_and_round_roll_the_same_sequence_and_others_do_not() {
        let rolls = |seed, round| {
            let mut dice = Dice::new(seed, round);
            (0..8).map(|_| dice.below(1000)).collect::<Vec<_>>()
        };
        assert_eq!(rolls(42, 7), rolls(42, 7));
        assert_ne!(rolls(42, 7), rolls(43, 7));
        assert_ne!(rolls(42, 7), rolls(42, 8));
    }
}
