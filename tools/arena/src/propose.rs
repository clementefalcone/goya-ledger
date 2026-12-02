use crate::scenario::parse_scenarios;
use serde_json::{json, Value};

const CONTRACT: &str = include_str!("contract.md");
const EXAMPLE: &str = include_str!("../scenarios/alias-foreign-revoke.json");
const MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const DEFAULT_MODEL: &str = "claude-haiku-4-5-20251001";
const MAX_OUTPUT_TOKENS: u64 = 8000;
const MAX_SCENARIOS: u64 = 5;
const DOLLARS_PER_MILLION_TOKENS: [(&str, f64, f64); 1] = [(DEFAULT_MODEL, 1.0, 5.0)];

const PERSONAS: [(&str, &str); 4] = [
    (
        "identity_thief",
        "take control of, sign in as, or speak for another person's DID",
    ),
    (
        "data_destroyer",
        "erase, overwrite or roll back data that belongs to another person",
    ),
    (
        "issuer_impersonator",
        "make the ledger hold or revoke credentials an issuer never signed",
    ),
    (
        "alias_squatter",
        "claim, steal or silently lose aliases that belong to someone else",
    ),
];

pub struct Proposal {
    pub model: String,
    pub max_tokens: u64,
    pub count: u64,
    pub persona: String,
    pub known_attacks: Vec<String>,
}

pub fn propose(proposal: &Proposal) -> Result<(String, String), String> {
    let goal = PERSONAS
        .iter()
        .find(|(name, _)| *name == proposal.persona)
        .map(|(_, goal)| *goal)
        .ok_or_else(|| {
            let names: Vec<_> = PERSONAS.iter().map(|(name, _)| *name).collect();
            format!(
                "unknown persona {:?}; pick one of {names:?}",
                proposal.persona
            )
        })?;
    if proposal.max_tokens > MAX_OUTPUT_TOKENS || proposal.count > MAX_SCENARIOS {
        return Err(format!(
            "budget cap: at most {MAX_OUTPUT_TOKENS} output tokens and {MAX_SCENARIOS} scenarios per call"
        ));
    }
    let api_key = std::env::var("ANTHROPIC_API_KEY")
        .map_err(|_| "ANTHROPIC_API_KEY is not set".to_string())?;
    let request = json!({
        "model": proposal.model,
        "max_tokens": proposal.max_tokens,
        "system": format!("You are a red-team attacker against a lab node of the Goya ledger. You only write attack scenarios in the JSON format below; a Rust engine runs them against an isolated lab node and an oracle decides.\n\n{CONTRACT}\n\nExample scenario:\n{EXAMPLE}"),
        "messages": [{
            "role": "user",
            "content": format!(
                "Persona {}: your goal is to {goal}. Propose {} new scenarios that differ from these known attacks: {}. Each must be self-contained, use honest setup steps with require_status, and expect the state an honest node keeps. Answer with one JSON array and nothing else.",
                proposal.persona,
                proposal.count,
                proposal.known_attacks.join(", ")
            ),
        }],
    });
    let response: Value = ureq::post(MESSAGES_URL)
        .set("x-api-key", &api_key)
        .set("anthropic-version", "2023-06-01")
        .send_json(&request)
        .map_err(|error| format!("Anthropic API call failed: {error}"))?
        .into_json()
        .map_err(|error| format!("Anthropic API answered without JSON: {error}"))?;
    let text = response["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("Anthropic API answered without text: {response}"))?;
    let array = text
        .find('[')
        .zip(text.rfind(']'))
        .map(|(start, end)| &text[start..=end])
        .ok_or_else(|| format!("the model answered without a JSON array: {text}"))?;
    parse_scenarios(array)?;
    Ok((
        array.to_string(),
        spend(&proposal.model, &response["usage"]),
    ))
}

fn spend(model: &str, usage: &Value) -> String {
    let input = usage["input_tokens"].as_u64().unwrap_or(0);
    let output = usage["output_tokens"].as_u64().unwrap_or(0);
    let price = DOLLARS_PER_MILLION_TOKENS
        .iter()
        .find(|(priced, _, _)| *priced == model)
        .map_or(
            "no price on file for this model".to_string(),
            |(_, input_price, output_price)| {
                format!(
                    "≈ US${:.4}",
                    (input as f64 * input_price + output as f64 * output_price) / 1_000_000.0
                )
            },
        );
    format!("{input} input + {output} output tokens, {price}")
}

pub fn default_model() -> &'static str {
    DEFAULT_MODEL
}
