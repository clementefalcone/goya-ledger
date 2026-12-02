use serde_json::{json, Value};
use std::collections::BTreeMap;

struct KnownFinding {
    attack: &'static str,
    title: &'static str,
    severity: &'static str,
    endpoint: &'static str,
    root_cause: &'static str,
    impact: &'static str,
    fix: &'static str,
    repair: &'static str,
}

const KNOWN_FINDINGS: [KnownFinding; 2] = [
    KnownFinding {
        attack: "vault/stale_replay",
        title: "Rollback de bóveda por replay",
        severity: "🔴",
        endpoint: "bóveda · POST /vault/store",
        root_cause: "`src/api/handlers/vault.rs`: `write_vault` sobrescribe sin versión y el mensaje firmado `vault:store:{did}:{recovery}:{wallet}` no lleva frescura",
        impact: "Quien capture una escritura vieja y válida revierte el respaldo cifrado de la víctima sin su llave",
        fix: "Versión monótona dentro del mensaje firmado; rechazar versión ≤ a la guardada",
        repair: "requiere decisión (propuesta en `design/vault-anti-rollback`, rompe compatibilidad)",
    },
    KnownFinding {
        attack: "alias/concurrent_commitment_register",
        title: "Carrera en la unicidad del commitment de alias",
        severity: "🟠",
        endpoint: "alias · POST /alias/register",
        root_cause: "`src/api/handlers/alias.rs`: `read_alias` y `write_alias` no son atómicos",
        impact: "Dos DIDs reciben 200 por el mismo commitment y uno pierde su alias en silencio",
        fix: "Revisión y escritura bajo un mismo candado",
        repair: "preparada en `fix/alias-commitment-toctou` (verificada 0/200 con el Arena), sin desplegar",
    },
];

const UNKNOWN_FINDING: KnownFinding = KnownFinding {
    attack: "",
    title: "Brecha sin catalogar",
    severity: "🟡",
    endpoint: "investigar",
    root_cause: "investigar",
    impact: "investigar",
    fix: "investigar",
    repair: "sin receta",
};

fn known_finding(attack: &str) -> &'static KnownFinding {
    KNOWN_FINDINGS
        .iter()
        .find(|known| known.attack == attack)
        .unwrap_or(&UNKNOWN_FINDING)
}

pub struct Sighting {
    pub round: u64,
    pub intensity: f64,
    pub mutation: &'static str,
    pub detail: String,
}

struct Finding {
    first: Sighting,
    mutations: Vec<&'static str>,
    count: usize,
}

#[derive(Default)]
pub struct Findings {
    by_attack: BTreeMap<String, Finding>,
}

impl Findings {
    pub fn record(&mut self, attack: &str, sighting: Sighting) {
        let mutation = sighting.mutation;
        let finding = self
            .by_attack
            .entry(attack.to_string())
            .or_insert_with(|| Finding {
                first: sighting,
                mutations: Vec::new(),
                count: 0,
            });
        finding.count += 1;
        if !finding.mutations.contains(&mutation) {
            finding.mutations.push(mutation);
        }
    }

    pub fn len(&self) -> usize {
        self.by_attack.len()
    }

    pub fn summaries(&self, replay: &dyn Fn(u64) -> String) -> Value {
        self.by_attack
            .iter()
            .map(|(attack, finding)| {
                let known = known_finding(attack);
                json!({
                    "attack": attack,
                    "title": known.title,
                    "severity": known.severity,
                    "count": finding.count,
                    "first_round": finding.first.round,
                    "replay": replay(finding.first.round),
                    "repair": known.repair,
                })
            })
            .collect()
    }

    pub fn report(&self, header: &str, replay: &dyn Fn(u64) -> String) -> String {
        let sections: Vec<String> = self
            .by_attack
            .iter()
            .map(|(attack, finding)| {
                let known = known_finding(attack);
                format!(
                    "## {} — `{attack}`\n\n- Severidad: {}\n- Superficie y endpoint: {}\n- Causa raíz: {}\n- Reproducción: `{}` sobre un nodo de laboratorio limpio · visto {} veces, primera en la ronda {} con intensidad {:.2} · mutaciones: {}\n- Evidencia: {}\n- Impacto: {}\n- Arreglo propuesto: {}\n- Reparación: {}\n",
                    known.title,
                    known.severity,
                    known.endpoint,
                    known.root_cause,
                    replay(finding.first.round),
                    finding.count,
                    finding.first.round,
                    finding.first.intensity,
                    finding.mutations.join(", "),
                    finding.first.detail,
                    known.impact,
                    known.fix,
                    known.repair,
                )
            })
            .collect();
        format!(
            "# Goya Arena — hallazgos\n\n{header}\n\n{}",
            sections.join("\n")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Findings, Sighting};

    fn sighting(round: u64, mutation: &'static str) -> Sighting {
        Sighting {
            round,
            intensity: 0.7,
            mutation,
            detail: format!("round {round}"),
        }
    }

    #[test]
    fn repeated_breaches_of_one_attack_report_once_from_the_first_round() {
        let mut findings = Findings::default();
        findings.record("vault/stale_replay", sighting(9, "replay_older_write"));
        findings.record("vault/stale_replay", sighting(4, "replay_older_write"));
        findings.record("alias/unseen", sighting(5, "signature_bitflip"));
        let report = findings.report("seed 1", &|round| format!("replay {round}"));
        assert_eq!(findings.len(), 2);
        assert_eq!(report.matches("Rollback de bóveda por replay").count(), 1);
        assert!(report.contains("`replay 9`") && report.contains("visto 2 veces"));
        assert!(report.contains("Brecha sin catalogar — `alias/unseen`"));
    }
}
