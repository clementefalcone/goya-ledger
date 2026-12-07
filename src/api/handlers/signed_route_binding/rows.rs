use super::{
    holder_jwk, post, row, vault_entry, Keys, Row, ED25519, ML_DSA, NOTARIZED_HASH,
    PAIRWISE_SECRET, PID_VCT, TSA_NAME,
};
use crate::api::handlers::identity::{issue_challenge, now_secs};
use crate::api::handlers::oid4vci::offer_message;
use crate::api::handlers::pin::pin_generate_message;
use crate::api::handlers::vault::vault_read_message;
use crate::crypto::hasher::HashAlgorithm;
use crate::identity::civil_anchor::bind_civil_anchor_message;
use crate::identity::credential_ops;
use crate::identity::issuer_keys::credential_key_message;
use crate::identity::login_factors::login_message;
use crate::identity::operations;
use crate::identity::pairwise::{subject_for, Audience};
use crate::identity::recovery_commitment::commit_recovery_message;
use crate::identity::sd_jwt::{issue_sd_jwt_vc, sign_compact_jwt, VcClaims};
use crate::identity::state_version::{versioned_message, StateChange, VersionClaim};
use crate::identity::vault_entries::{add_vault_entry_message, revoke_vault_entry_message};
use crate::signature::notarization::{notarize_payload, transfer_payload};
use crate::signature::SignatureLevel;
use crate::storage::traits::{Credential, OwnershipTransfer, SecondaryKey, SecondaryKeyAlgorithm};
use crate::transaction::value::{savings_lock_message, savings_release_message, transfer_message};
use crate::tsa::{TstInfo, TSA_POLICY_OID};
use actix_web::http::Method;
use serde_json::{json, Value};

fn first_version(change: &StateChange) -> String {
    versioned_message(
        change,
        &VersionClaim {
            version: 1,
            previous_hash: String::new(),
        },
    )
}

fn issuer_url(did: &str) -> String {
    format!("https://localhost:8080/api/v1/issuers/{did}")
}

fn upgrade_request(keys: &Keys) -> (SecondaryKey, String) {
    let secondary_key = SecondaryKey {
        algorithm: SecondaryKeyAlgorithm::SlhDsaShake128f,
        public_key: keys.secondary.public_key(),
    };
    let message = operations::upgrade_message(&keys.ml.did(), &secondary_key);
    (secondary_key, message)
}

fn rotate_request(keys: &Keys) -> String {
    operations::rotate_message(&keys.ml.did(), &keys.fresh.public_key(), &keys.ed.did())
}

fn civil_anchor_request(keys: &Keys) -> String {
    bind_civil_anchor_message(&keys.ml.did(), &keys.holder.did(), &"ab".repeat(32), None)
}

pub(super) fn rows<'a>(keys: &'a Keys, transaction_id: &str) -> Vec<Row<'a>> {
    let now = now_secs();
    let (ml, holder) = (keys.ml.did(), keys.holder.did());
    vec![
        row(
            "alias_register",
            "owner",
            post("/alias/register".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let (did, commitment) = (keys.ml.did(), "ef".repeat(32));
                let change = StateChange {
                    resource: "alias",
                    action: "register",
                    key: &commitment,
                    content: &did,
                };
                json!({"did": did, "public_key": s.public_key(), "commitment": commitment, "salt": "ab".repeat(16), "encrypted_alias": "x", "signature": s.sign(&first_version(&change)), "signature_level": "simple", "signature_algorithm": ML_DSA, "version": 1})
            },
        ),
        row(
            "alias_revoke",
            "owner",
            post("/alias/revoke".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| {
                let (did, commitment) = (keys.ed.did(), "cd".repeat(32));
                let change = StateChange {
                    resource: "alias",
                    action: "revoke",
                    key: &commitment,
                    content: &did,
                };
                json!({"did": did, "public_key": s.public_key(), "commitment": commitment, "signature": s.sign(&first_version(&change)), "signature_level": "simple", "signature_algorithm": ED25519, "version": 1})
            },
        ),
        row(
            "submit_notarization",
            "owner",
            post("/notarize".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let (signer, content_hash) = (keys.ml.did(), "cd".repeat(32));
                let payload = notarize_payload(SignatureLevel::Simple, &signer, &content_hash, &[]);
                json!({"content_hash": content_hash, "signer": signer, "public_key": s.public_key(), "signature": s.sign(&payload), "signature_level": "simple", "signature_algorithm": ML_DSA})
            },
        ),
        row(
            "transfer_document",
            "owner",
            post(format!("/notarize/{NOTARIZED_HASH}/transfer")),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let transfer: OwnershipTransfer = serde_json::from_value(json!({"content_hash": NOTARIZED_HASH, "from_did": keys.ml.did(), "to_did": keys.ed.did(), "signature": "", "public_key": "", "transferred_at": 0})).unwrap();
                json!({"from_did": transfer.from_did, "to_did": transfer.to_did, "public_key": s.public_key(), "signature": s.sign(&transfer_payload(&transfer, 0)), "signature_level": "simple", "signature_algorithm": ML_DSA})
            },
        ),
        row(
            "store_write_identity",
            "owner",
            post("/store/identities".into()),
            (&keys.fresh, &keys.attacker_ml),
            move |s| {
                let did = keys.fresh.did();
                json!({"did": did, "public_key": keys.fresh.public_key(), "created_at": now, "updated_at": now, "status": "active", "signature": s.sign(&operations::register_message(&did, None))})
            },
        ),
        row(
            "revoke_identity",
            "owner",
            post(format!("/identity/{ml}/revoke")),
            (&keys.ml, &keys.attacker_ml),
            move |s| json!({"signature": s.sign(&operations::revoke_message(&keys.ml.did()))}),
        ),
        row(
            "upgrade_identity",
            "owner",
            post(format!("/identity/{ml}/upgrade")),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let (secondary_key, message) = upgrade_request(keys);
                json!({"secondary_key": secondary_key, "signature": s.sign(&message), "secondary_signature": keys.secondary.sign(&message)})
            },
        ),
        row(
            "upgrade_identity",
            "secondary",
            post(format!("/identity/{ml}/upgrade")),
            (&keys.secondary, &keys.attacker_secondary),
            move |s| {
                let (secondary_key, message) = upgrade_request(keys);
                json!({"secondary_key": secondary_key, "signature": keys.ml.sign(&message), "secondary_signature": s.sign(&message)})
            },
        ),
        row(
            "rotate_key",
            "recovery",
            post(format!("/identity/{ml}/rotate")),
            (&keys.recovery, &keys.attacker_ml),
            move |s| {
                let message = rotate_request(keys);
                json!({"new_public_key": keys.fresh.public_key(), "recovery_public_key": s.public_key(), "new_recovery_commitment": keys.ed.did(), "recovery_signature": s.sign(&message), "new_key_signature": keys.fresh.sign(&message)})
            },
        ),
        row(
            "rotate_key",
            "new key",
            post(format!("/identity/{ml}/rotate")),
            (&keys.fresh, &keys.attacker_ml),
            move |s| {
                let message = rotate_request(keys);
                json!({"new_public_key": keys.fresh.public_key(), "recovery_public_key": keys.recovery.public_key(), "new_recovery_commitment": keys.ed.did(), "recovery_signature": keys.recovery.sign(&message), "new_key_signature": s.sign(&message)})
            },
        ),
        row(
            "auth_verify",
            "owner",
            post("/identity/auth/verify".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let challenge = issue_challenge(&keys.ml.did());
                json!({"did": keys.ml.did(), "challenge": challenge, "signature": s.sign(&login_message(&challenge, &[]))})
            },
        ),
        row(
            "generate_pin",
            "owner",
            post("/pin/generate".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let challenge = issue_challenge(&keys.ml.did());
                json!({"did": keys.ml.did(), "challenge": challenge, "signature": s.sign(&pin_generate_message(&keys.ml.did(), &challenge))})
            },
        ),
        row(
            "add_vault_entry",
            "owner",
            post(format!("/identity/{ml}/vault")),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let entry = vault_entry("bb02");
                json!({"entry_id": entry.entry_id, "kind": "device", "label": entry.label, "sealed_key": entry.sealed_key, "signature": s.sign(&add_vault_entry_message(&keys.ml.did(), &entry))})
            },
        ),
        row(
            "revoke_vault_entry",
            "owner",
            post(format!("/identity/{ml}/vault/aa01/revoke")),
            (&keys.ml, &keys.attacker_ml),
            move |s| json!({"signature": s.sign(&revoke_vault_entry_message(&keys.ml.did(), "aa01"))}),
        ),
        row(
            "commit_recovery_key",
            "owner",
            post(format!("/identity/{holder}/recovery")),
            (&keys.holder, &keys.attacker_ml),
            move |s| json!({"recovery_commitment": keys.fresh.did(), "signature": s.sign(&commit_recovery_message(&keys.holder.did(), &keys.fresh.did()))}),
        ),
        row(
            "bind_civil_anchor",
            "holder",
            post(format!("/identity/{holder}/civil-anchor")),
            (&keys.holder, &keys.attacker_ml),
            move |s| {
                let message = civil_anchor_request(keys);
                json!({"anchor": "ab".repeat(32), "issuer_did": keys.ml.did(), "issuer_signature": keys.ml.sign(&message), "signature": s.sign(&message)})
            },
        ),
        row(
            "bind_civil_anchor",
            "issuer",
            post(format!("/identity/{holder}/civil-anchor")),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let message = civil_anchor_request(keys);
                json!({"anchor": "ab".repeat(32), "issuer_did": keys.ml.did(), "issuer_signature": s.sign(&message), "signature": keys.holder.sign(&message)})
            },
        ),
        row(
            "store_write_credential",
            "issuer",
            post("/store/credentials".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let mut credential = Credential {
                    id: "credential-new".to_string(),
                    issuer_did: keys.ml.did(),
                    subject_did: keys.ed.did(),
                    cred_type: "IdentityCredential".to_string(),
                    issued_at: now,
                    expires_at: now + 3600,
                    revoked_at: None,
                    claims: Value::Null,
                    signature: String::new(),
                    status: "active".to_string(),
                    claims_commitment: Some("ab".repeat(32)),
                    claims_salt: None,
                };
                credential.signature = s.sign(&credential_ops::issue_message(&credential));
                let mut body = serde_json::to_value(credential).unwrap();
                body["issuer_public_key"] = json!(s.public_key());
                body
            },
        ),
        row(
            "store_revoke_credential",
            "issuer",
            post("/store/credentials/credential-seeded/revoke".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| json!({"revoked_at": now, "issuer_public_key": s.public_key(), "signature": s.sign(&credential_ops::revoke_message("credential-seeded", now))}),
        ),
        row(
            "register_credential_key",
            "issuer",
            post(format!("/issuers/{holder}/credential-key")),
            (&keys.holder, &keys.attacker_ml),
            move |s| json!({"jwk": keys.spare_jwk, "registered_at": now, "public_key": s.public_key(), "signature": s.sign(&credential_key_message(&keys.holder.did(), &keys.spare_jwk, now))}),
        ),
        row(
            "publish_status_list",
            "credential key",
            (
                Method::PUT,
                format!("/api/v1/issuers/{ml}/status-lists/revocations"),
            ),
            (&keys.credential, &keys.attacker_credential),
            move |s| {
                let issuer = issuer_url(&keys.ml.did());
                let header = json!({"typ": "statuslist+jwt", "alg": "ES256"});
                let payload = json!({"iss": issuer, "sub": format!("{issuer}/status-lists/revocations"), "iat": now, "status_list": {"bits": 1, "lst": "eNrbuRgAAhcBXQ"}});
                json!({"status_list_jwt": s.jws(|provider| sign_compact_jwt(provider, &header, &payload).unwrap())})
            },
        ),
        row(
            "deliver_issuance",
            "credential key",
            post(format!("/issuers/{ml}/issuances/{transaction_id}")),
            (&keys.credential, &keys.attacker_credential),
            move |s| {
                let claims = VcClaims {
                    iss: issuer_url(&keys.ml.did()),
                    sub: "holder".to_string(),
                    iat: now,
                    exp: now + 3600,
                    vct: PID_VCT.to_string(),
                    claims: vec![("given_name".to_string(), json!("Ada"))],
                    cnf: Some(json!({"jwk": holder_jwk()})),
                    status: None,
                };
                json!({"credential": s.jws(|provider| issue_sd_jwt_vc(&claims, provider).unwrap().compact)})
            },
        ),
        row(
            "credential_offer_endpoint",
            "issuer",
            post("/credential_offer".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| {
                let configuration_id = "IdentityCredential_sd_jwt";
                json!({"issuer_did": keys.ml.did(), "issuer_public_key": s.public_key(), "credential_configuration_id": configuration_id, "issued_at": now, "signature": s.sign(&offer_message(&keys.ml.did(), configuration_id, now))})
            },
        ),
        row(
            "lock_savings",
            "owner",
            post("/savings/lock".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| json!({"did": keys.ed.did(), "amount": 1, "unlock_at": now + 3600, "nonce": 1, "signature": s.sign(&savings_lock_message(&keys.ed.did(), 1, now + 3600, 1))}),
        ),
        row(
            "release_savings",
            "owner",
            post("/savings/release".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| json!({"did": keys.ed.did(), "lock_id": "lock-q", "nonce": 1, "signature": s.sign(&savings_release_message(&keys.ed.did(), "lock-q", 1))}),
        ),
        row(
            "create_transaction",
            "owner",
            post("/transactions".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| json!({"from": keys.ed.did(), "to": keys.ml.did(), "amount": 1, "nonce": 1, "data": null, "signature": s.sign(&transfer_message(&keys.ed.did(), &keys.ml.did(), 1, 1))}),
        ),
        row(
            "vault_store",
            "owner",
            post("/vault/store".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| {
                let (did, wallet) = (keys.ed.did(), json!({"ciphertext": "y"}));
                let content = wallet.to_string();
                let change = StateChange {
                    resource: "vault",
                    action: "store",
                    key: &did,
                    content: &content,
                };
                json!({"did": did, "encrypted_wallet": wallet, "public_key": s.public_key(), "signature": s.sign(&first_version(&change)), "version": 1})
            },
        ),
        row(
            "vault_read",
            "owner",
            post("/vault/read".into()),
            (&keys.ed, &keys.attacker_ed),
            move |s| {
                let challenge = issue_challenge(&keys.ed.did());
                json!({"did": keys.ed.did(), "challenge": challenge, "public_key": s.public_key(), "signature": s.sign(&vault_read_message(&keys.ed.did(), &challenge))})
            },
        ),
        row(
            "verify_signature",
            "owner",
            post(format!("/identity/{ml}/verify-signature")),
            (&keys.ml, &keys.attacker_ml),
            |s| json!({"message": "hello", "signature": s.sign("hello")}),
        ),
        row(
            "verify_subject_signature",
            "owner",
            post("/pairwise/verify-signature".into()),
            (&keys.ml, &keys.attacker_ml),
            move |s| json!({"audience": "salud", "subject": subject_for(&PAIRWISE_SECRET, Audience::Salud, &keys.ml.did()).unwrap(), "message": "hello", "signature": s.sign("hello")}),
        ),
        row(
            "verify_timestamp",
            "tsa",
            post("/tsa/verify".into()),
            (&keys.node, &keys.attacker_ml),
            move |s| {
                let tst_info = TstInfo {
                    version: 1,
                    policy: TSA_POLICY_OID.to_string(),
                    hash_algorithm: HashAlgorithm::Sha256,
                    message_imprint: "ab".repeat(32),
                    serial_number: 1,
                    gen_time: now,
                    accuracy_secs: 1,
                    ordering: false,
                    nonce: None,
                    tsa_name: TSA_NAME.to_string(),
                };
                json!({"id": "token", "signature": s.sign(&tst_info.signing_payload()), "public_key": s.public_key(), "signature_algorithm": ML_DSA, "tst_info": tst_info})
            },
        ),
    ]
}
