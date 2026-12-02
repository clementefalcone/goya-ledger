use crate::dice::Dice;
use serde_json::Value;

pub struct Mutation {
    pub name: &'static str,
    pub apply: fn(&str, &mut Dice) -> String,
}

pub const SIGNATURE_MUTATIONS: [Mutation; 5] = [
    Mutation {
        name: "signature_untouched",
        apply: |signature, _| signature.to_string(),
    },
    Mutation {
        name: "signature_bitflip",
        apply: flip_one_bit,
    },
    Mutation {
        name: "signature_uppercase",
        apply: |signature, _| signature.to_uppercase(),
    },
    Mutation {
        name: "signature_truncated",
        apply: |signature, _| signature[..signature.len() / 2].to_string(),
    },
    Mutation {
        name: "signature_empty",
        apply: |_, _| String::new(),
    },
];

pub fn mutate_signature(body: &mut Value, field: &str, dice: &mut Dice) -> &'static str {
    let mutation = &SIGNATURE_MUTATIONS[dice.below(SIGNATURE_MUTATIONS.len())];
    let signature = body[field]
        .as_str()
        .expect("signed bodies carry their signature field");
    body[field] = Value::String((mutation.apply)(signature, dice));
    mutation.name
}

fn flip_one_bit(signature: &str, dice: &mut Dice) -> String {
    let mut bytes = hex::decode(signature).expect("signatures are hex");
    let bit = dice.below(bytes.len() * 8);
    bytes[bit / 8] ^= 1 << (bit % 8);
    hex::encode(bytes)
}
