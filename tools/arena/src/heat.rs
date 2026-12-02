use std::f64::consts::TAU;

pub const COLD: f64 = 0.0;
pub const WARM: f64 = 0.2;
pub const HOT: f64 = 0.6;

const RAMP_ROUNDS: f64 = 60.0;
const WAVE_ROUNDS: u64 = 15;
const WAVE_FLOOR: f64 = 0.3;

pub struct Heat {
    pub wave: u64,
    pub intensity: f64,
}

pub fn heat_at(round: u64) -> Heat {
    let base = (round as f64 / RAMP_ROUNDS).min(1.0);
    let swell = (1.0 - (TAU * round as f64 / WAVE_ROUNDS as f64).cos()) / 2.0;
    Heat {
        wave: round / WAVE_ROUNDS + 1,
        intensity: base * (WAVE_FLOOR + (1.0 - WAVE_FLOOR) * swell),
    }
}

#[cfg(test)]
mod tests {
    use super::{heat_at, HOT, WARM};

    #[test]
    fn first_wave_stays_cold_and_later_waves_turn_hot() {
        let peak = |rounds: std::ops::Range<u64>| {
            rounds
                .map(|round| heat_at(round).intensity)
                .fold(0.0, f64::max)
        };
        assert!(peak(1..15) < WARM);
        assert!(peak(45..60) > HOT);
        assert!((1..500).all(|round| (0.0..=1.0).contains(&heat_at(round).intensity)));
    }
}
