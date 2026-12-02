use serde_json::Value;

pub enum Verdict {
    Held,
    Breach(String),
}

pub fn expect_state(what: &str, expected: &Value, read_back: &Value) -> Verdict {
    if expected == read_back {
        return Verdict::Held;
    }
    Verdict::Breach(format!(
        "{what}: expected {expected}, read back {read_back}"
    ))
}
