use crate::dice::Dice;
use crate::identity::Identity;
use crate::oracle::{expect_state, Verdict};
use crate::target::{Reply, Target};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_IDENTITIES: usize = 4;
const MAX_STEPS: usize = 12;
const MAX_RANDOM_HEX: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub persona: String,
    pub hypothesis: String,
    identities: Vec<String>,
    #[serde(default)]
    values: BTreeMap<String, Value>,
    steps: Vec<Call>,
    oracle: Read,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    method: Method,
    path: String,
    #[serde(default)]
    body: Value,
    #[serde(default)]
    require_status: Option<u16>,
    #[serde(default)]
    capture: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    method: Method,
    path: String,
    #[serde(default)]
    body: Value,
    pointer: String,
    expect: Value,
}

#[derive(Deserialize, Clone, Copy)]
enum Method {
    #[serde(rename = "GET")]
    Get,
    #[serde(rename = "POST")]
    Post,
}

pub fn parse_scenarios(text: &str) -> Result<Vec<Scenario>, String> {
    let scenarios: Vec<Scenario> =
        serde_json::from_str(text).map_err(|error| format!("scenarios are not valid: {error}"))?;
    scenarios.iter().try_for_each(Scenario::check_limits)?;
    Ok(scenarios)
}

impl Scenario {
    fn check_limits(&self) -> Result<(), String> {
        let is_name = |name: &String| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        };
        let paths = self
            .steps
            .iter()
            .map(|step| &step.path)
            .chain([&self.oracle.path]);
        let problems = [
            (
                (1..=MAX_IDENTITIES).contains(&self.identities.len()),
                "needs 1 to 4 identities",
            ),
            (
                self.identities
                    .iter()
                    .chain(self.values.keys())
                    .all(is_name),
                "names use lowercase letters and _ only",
            ),
            (
                (1..=MAX_STEPS).contains(&self.steps.len()),
                "needs 1 to 12 steps",
            ),
            (
                paths.clone().all(|path| path.starts_with('/')),
                "paths are relative to the lab node and start with /",
            ),
            (
                paths
                    .clone()
                    .all(|path| !path.contains("..") && !path.contains("://")),
                "paths cannot leave the lab node",
            ),
        ];
        match problems.iter().find(|(holds, _)| !holds) {
            Some((_, problem)) => Err(format!("scenario {}: {problem}", self.name)),
            None => Ok(()),
        }
    }

    pub fn judge(&self, target: &Target, seed: u64, index: u64) -> Result<Verdict, String> {
        let control = self.run(target, &mut Dice::new(seed, 2 * index), false)?;
        if let Verdict::Breach(detail) = control {
            return Err(format!(
                "invalid oracle, it fails with the attack steps removed: {detail}"
            ));
        }
        self.run(target, &mut Dice::new(seed, 2 * index + 1), true)
    }

    fn run(&self, target: &Target, dice: &mut Dice, with_attack: bool) -> Result<Verdict, String> {
        let mut context = Context {
            identities: self
                .identities
                .iter()
                .map(|name| (name.clone(), Identity::from_seed(dice.bytes())))
                .collect(),
            variables: BTreeMap::new(),
            dice,
        };
        for (name, value) in &self.values {
            let rendered = context.render(value)?;
            context.variables.insert(name.clone(), rendered);
        }
        let steps = self
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| with_attack || step.require_status.is_some());
        for (index, step) in steps {
            let reply = context.send(target, step.method, &step.path, &step.body)?;
            if let Some(status) = step.require_status {
                reply.require_ref(status, &format!("{} step {}", self.name, index + 1))?;
            }
            for (name, pointer) in &step.capture {
                let captured = reply.body.pointer(pointer).cloned().ok_or_else(|| {
                    format!("{} step {} has nothing at {pointer}", self.name, index + 1)
                })?;
                context.variables.insert(name.clone(), captured);
            }
        }
        let read = &self.oracle;
        let reply = context.send(target, read.method, &read.path, &read.body)?;
        let observed = match reply.status {
            200 => reply
                .body
                .pointer(&read.pointer)
                .cloned()
                .unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let expected = context.render(&read.expect)?;
        Ok(expect_state(&self.hypothesis, &expected, &observed))
    }
}

struct Context<'a> {
    identities: BTreeMap<String, Identity>,
    variables: BTreeMap<String, Value>,
    dice: &'a mut Dice,
}

impl Context<'_> {
    fn send(
        &mut self,
        target: &Target,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Result<Reply, String> {
        let path = self.interpolate(path)?;
        match method {
            Method::Get => target.get(&path),
            Method::Post => {
                let body = self.render(body)?;
                target.post(&path, &body)
            }
        }
    }

    fn render(&mut self, value: &Value) -> Result<Value, String> {
        match value {
            Value::Object(fields) if fields.contains_key("$sign") => self.sign(&fields["$sign"]),
            Value::Object(fields) => fields
                .iter()
                .map(|(key, field)| Ok((key.clone(), self.render(field)?)))
                .collect::<Result<Map<_, _>, String>>()
                .map(Value::Object),
            Value::Array(items) => items
                .iter()
                .map(|item| self.render(item))
                .collect::<Result<_, _>>()
                .map(Value::Array),
            Value::String(text) => self.render_text(text),
            other => Ok(other.clone()),
        }
    }

    fn render_text(&mut self, text: &str) -> Result<Value, String> {
        let whole_token = text
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .filter(|token| is_token(token));
        match whole_token.map(|token| self.resolve(token)).transpose()? {
            Some(value) if !value.is_string() => Ok(value),
            _ => self.interpolate(text).map(Value::String),
        }
    }

    fn sign(&mut self, directive: &Value) -> Result<Value, String> {
        let signer = directive["by"].as_str().unwrap_or_default();
        let template = directive["message"]
            .as_str()
            .ok_or_else(|| format!("$sign by {signer:?} has no message"))?;
        let message = self.interpolate(template)?;
        let identity = self
            .identities
            .get(signer)
            .ok_or_else(|| format!("$sign by unknown identity {signer:?}"))?;
        Ok(Value::String(identity.sign(&message)))
    }

    fn interpolate(&mut self, text: &str) -> Result<String, String> {
        let mut rendered = String::new();
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            let token = rest[open + 1..].split_once('}').map(|(token, _)| token);
            match token.filter(|token| is_token(token)) {
                Some(token) => {
                    rendered.push_str(&rest[..open]);
                    rendered.push_str(&as_text(&self.resolve(token)?));
                    rest = &rest[open + token.len() + 2..];
                }
                None => {
                    rendered.push_str(&rest[..=open]);
                    rest = &rest[open + 1..];
                }
            }
        }
        rendered.push_str(rest);
        Ok(rendered)
    }

    fn resolve(&mut self, token: &str) -> Result<Value, String> {
        if let Some(length) = token.strip_prefix("random:") {
            let length: usize = length
                .parse()
                .ok()
                .filter(|length| (1..=MAX_RANDOM_HEX).contains(length))
                .ok_or_else(|| format!("{{{token}}} needs a length from 1 to 64"))?;
            return Ok(Value::String(self.dice.hex(length)));
        }
        let identity_field = token.split_once('.').and_then(|(name, field)| {
            let identity = self.identities.get(name)?;
            match field {
                "did" => Some(identity.did.clone()),
                "public_key" => Some(identity.public_key.clone()),
                _ => None,
            }
        });
        identity_field
            .map(Value::String)
            .or_else(|| self.variables.get(token).cloned())
            .ok_or_else(|| format!("{{{token}}} is not an identity field, value or capture"))
    }
}

fn is_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:".contains(&b))
}

fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_scenarios, Context};
    use crate::dice::Dice;
    use crate::identity::Identity;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn renders_identities_values_signatures_and_literal_json() {
        let mut dice = Dice::new(1, 1);
        let victim = Identity::from_seed([7; 32]);
        let did = victim.did.clone();
        let expected_signature =
            victim.sign(&format!("vault:store:{did}::{{\"ciphertext\":\"ab\"}}"));
        let mut context = Context {
            identities: BTreeMap::from([("victim".to_string(), victim)]),
            variables: BTreeMap::from([("backup".to_string(), json!({ "ciphertext": "ab" }))]),
            dice: &mut dice,
        };
        let rendered = context
            .render(&json!({
                "did": "{victim.did}",
                "encrypted_wallet": "{backup}",
                "note": "{\"kept\": true}",
                "signature": { "$sign": { "by": "victim", "message": "vault:store:{victim.did}::{backup}" } },
            }))
            .unwrap();
        assert_eq!(rendered["did"], json!(did));
        assert_eq!(rendered["encrypted_wallet"], json!({ "ciphertext": "ab" }));
        assert_eq!(rendered["note"], json!("{\"kept\": true}"));
        assert_eq!(rendered["signature"], json!(expected_signature));
        assert!(context.render(&json!("{missing}")).is_err());
    }

    #[test]
    fn rejects_scenarios_that_leave_the_lab_node_or_carry_unknown_fields() {
        let scenario = |path: &str, extra: &str| {
            format!(
                r#"[{{"name":"x","persona":"p","hypothesis":"h","identities":["victim"],{extra}
                "steps":[{{"method":"GET","path":"{path}"}}],
                "oracle":{{"method":"GET","path":"/health","pointer":"/data","expect":null}}}}]"#
            )
        };
        assert!(parse_scenarios(&scenario("/health", "")).is_ok());
        assert!(parse_scenarios(&scenario("https://evil.example/x", "")).is_err());
        assert!(parse_scenarios(&scenario("/../admin", "")).is_err());
        assert!(parse_scenarios(&scenario("/health", r#""shell":"rm -rf /","#)).is_err());
    }
}
