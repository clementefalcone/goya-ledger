use crate::dice::Dice;
use crate::identity::Identity;
use crate::oracle::{expect_state, Verdict};
use crate::target::{Reply, Target};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_IDENTITIES: usize = 4;
const MAX_STEPS: usize = 16;
const MAX_RANDOM_HEX: usize = 64;
const LAB_CLOCK_FILE: &str = "ARENA_LAB_CLOCK_FILE";
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    pub persona: String,
    pub hypothesis: String,
    identities: Vec<String>,
    #[serde(default)]
    seeded_identities: BTreeMap<String, String>,
    #[serde(default)]
    values: BTreeMap<String, Value>,
    steps: Vec<Step>,
    oracle: Read,
    #[serde(default)]
    pub covers: Vec<String>,
}

pub struct Replay {
    pub step: usize,
    pub path: String,
    pub verdict: Verdict,
}

struct Sent {
    step: usize,
    method: Method,
    path: String,
    body: Value,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Step {
    Call(Call),
    Clock(ClockJump),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockJump {
    advance_lab_clock_days: u64,
}

impl Step {
    fn call(&self) -> Option<&Call> {
        match self {
            Step::Call(call) => Some(call),
            Step::Clock(_) => None,
        }
    }

    fn is_setup(&self) -> bool {
        self.call().is_none_or(|call| call.require_status.is_some())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    method: Method,
    path: String,
    #[serde(default)]
    body: Value,
    #[serde(default)]
    require_status: Option<RequiredStatus>,
    #[serde(default)]
    capture: BTreeMap<String, String>,
}

impl Call {
    fn accept(&self, reply: &Reply, context: &mut Context, label: &str) -> Result<(), String> {
        if let Some(required) = &self.require_status {
            if !required.allows(reply.status) {
                return Err(format!("{label} got {}: {}", reply.status, reply.body));
            }
        }
        for (name, pointer) in &self.capture {
            let captured = reply
                .body
                .pointer(pointer)
                .cloned()
                .ok_or_else(|| format!("{label} has nothing at {pointer}"))?;
            context.variables.insert(name.clone(), captured);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RequiredStatus {
    One(u16),
    AnyOf(Vec<u16>),
}

impl RequiredStatus {
    fn allows(&self, status: u16) -> bool {
        match self {
            RequiredStatus::One(required) => *required == status,
            RequiredStatus::AnyOf(allowed) => allowed.contains(&status),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    #[serde(default)]
    prepare: Option<Call>,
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
            .filter_map(Step::call)
            .chain(&self.oracle.prepare)
            .map(|call| &call.path)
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
                "needs 1 to 16 steps",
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

    pub fn sweep(&self, target: &Target, seed: u64, index: u64) -> Result<Vec<Replay>, String> {
        if let Some(position) = self.steps.iter().position(|step| !step.is_setup()) {
            return Err(format!(
                "sweep {}: step {} has no require_status, every step of a sweep is honest",
                self.name,
                position + 1
            ));
        }
        let calls = self
            .steps
            .iter()
            .filter(|step| step.call().is_some())
            .count();
        (0..calls)
            .map(|replayed| {
                let mut dice = Dice::new(seed, index * 1_000 + replayed as u64);
                let mut context = self.context(&mut dice)?;
                let sent = self.play(target, &mut context, true)?;
                if let Verdict::Breach(detail) = self.observe(target, &mut context)? {
                    return Err(format!(
                        "the honest sequence does not reach the expected state: {detail}"
                    ));
                }
                let request = &sent[replayed];
                target_send(target, request.method, &request.path, &request.body)?;
                Ok(Replay {
                    step: request.step,
                    path: request.path.clone(),
                    verdict: self.observe(target, &mut context)?,
                })
            })
            .collect()
    }

    fn context<'a>(&self, dice: &'a mut Dice) -> Result<Context<'a>, String> {
        let mut identities: BTreeMap<String, Identity> = self
            .identities
            .iter()
            .map(|name| (name.clone(), Identity::from_seed(dice.bytes())))
            .collect();
        for (name, seed) in &self.seeded_identities {
            identities.insert(name.clone(), Identity::from_hex_seed(seed)?);
        }
        let mut context = Context {
            identities,
            variables: BTreeMap::new(),
            dice,
        };
        for (name, value) in &self.values {
            let rendered = context.render(value)?;
            context.variables.insert(name.clone(), rendered);
        }
        Ok(context)
    }

    fn run(&self, target: &Target, dice: &mut Dice, with_attack: bool) -> Result<Verdict, String> {
        let mut context = self.context(dice)?;
        self.play(target, &mut context, with_attack)?;
        self.observe(target, &mut context)
    }

    fn play(
        &self,
        target: &Target,
        context: &mut Context,
        with_attack: bool,
    ) -> Result<Vec<Sent>, String> {
        let mut sent = vec![];
        let steps = self
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| with_attack || step.is_setup());
        for (index, step) in steps {
            let step = match step {
                Step::Clock(jump) => {
                    advance_lab_clock(jump.advance_lab_clock_days)?;
                    continue;
                }
                Step::Call(call) => call,
            };
            let path = context.interpolate(&step.path)?;
            let body = match step.method {
                Method::Get => Value::Null,
                Method::Post => context.render(&step.body)?,
            };
            let reply = target_send(target, step.method, &path, &body)?;
            sent.push(Sent {
                step: index + 1,
                method: step.method,
                path,
                body,
            });
            step.accept(
                &reply,
                context,
                &format!("{} step {}", self.name, index + 1),
            )?;
        }
        Ok(sent)
    }

    fn observe(&self, target: &Target, context: &mut Context) -> Result<Verdict, String> {
        let read = &self.oracle;
        if let Some(call) = &read.prepare {
            let reply = context.send(target, call.method, &call.path, &call.body)?;
            call.accept(&reply, context, &format!("{} oracle prepare", self.name))?;
        }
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

fn target_send(target: &Target, method: Method, path: &str, body: &Value) -> Result<Reply, String> {
    match method {
        Method::Get => target.get(path),
        Method::Post => target.post(path, body),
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
        let body = match method {
            Method::Get => Value::Null,
            Method::Post => self.render(body)?,
        };
        target_send(target, method, &path, &body)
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
        if let Some(seconds) = token.strip_prefix("lab_time:") {
            let seconds: u64 = seconds
                .parse()
                .map_err(|_| format!("{{{token}}} needs whole seconds after lab_time:"))?;
            return Ok(Value::from(lab_now()? + seconds));
        }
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

fn advance_lab_clock(days: u64) -> Result<(), String> {
    let path = std::env::var(LAB_CLOCK_FILE).map_err(|_| {
        format!("advance_lab_clock_days needs {LAB_CLOCK_FILE}, the libfaketime timestamp file the lab node reads")
    })?;
    move_clock(std::path::Path::new(&path), days)
}

fn lab_now() -> Result<u64, String> {
    let path = std::env::var(LAB_CLOCK_FILE).map_err(|_| {
        format!(
            "lab_time needs {LAB_CLOCK_FILE}, the libfaketime timestamp file the lab node reads"
        )
    })?;
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("system clock is before 1970: {error}"))?;
    Ok(since_epoch.as_secs() + clock_offset(std::path::Path::new(&path))?)
}

fn clock_offset(path: &std::path::Path) -> Result<u64, String> {
    let shown = path.display();
    match std::fs::read_to_string(path) {
        Ok(text) => text
            .trim()
            .trim_start_matches('+')
            .parse::<u64>()
            .map_err(|_| format!("{shown} holds {text:?}, not a +seconds offset")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(format!("could not read the lab clock {shown}: {error}")),
    }
}

fn move_clock(path: &std::path::Path, days: u64) -> Result<(), String> {
    let shown = path.display();
    let moved = clock_offset(path)? + days * SECONDS_PER_DAY;
    std::fs::write(path, format!("+{moved}\n"))
        .map_err(|error| format!("could not move the lab clock {shown}: {error}"))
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
    use super::{move_clock, parse_scenarios, Context};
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

    #[test]
    fn clock_jumps_are_setup_steps_that_accumulate_in_the_lab_clock_file() {
        let text = r#"[{"name":"x","persona":"p","hypothesis":"h","identities":["victim"],
            "steps":[{"advance_lab_clock_days":16},{"method":"GET","path":"/health"}],
            "oracle":{"method":"GET","path":"/health","pointer":"/data","expect":null}}]"#;
        let scenarios = parse_scenarios(text).unwrap();
        assert!(scenarios[0].steps[0].is_setup());
        assert!(!scenarios[0].steps[1].is_setup());
        let clock = std::env::temp_dir().join(format!("arena-clock-{}", std::process::id()));
        let _ = std::fs::remove_file(&clock);
        move_clock(&clock, 16).unwrap();
        move_clock(&clock, 1).unwrap();
        assert_eq!(std::fs::read_to_string(&clock).unwrap(), "+1468800\n");
        std::fs::write(&clock, "tomorrow").unwrap();
        assert!(move_clock(&clock, 1).is_err());
        std::fs::remove_file(&clock).unwrap();
    }
}
