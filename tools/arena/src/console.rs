use serde_json::Value;

const TEMPLATE: &str = include_str!("console.html");
const DATA_SLOT: &str = "\"__ARENA_DATA__\"";

pub fn write_console(path: &str, campaign: &Value) -> Result<(), String> {
    let embedded = campaign.to_string().replace("</", "<\\/");
    std::fs::write(path, TEMPLATE.replace(DATA_SLOT, &embedded))
        .map_err(|error| format!("could not write the console to {path}: {error}"))
}
