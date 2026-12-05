# Goya node API contract for attack scenarios

All paths are relative to the lab node API root (for example `/vault/store`). Responses are JSON: `{"data": ...}` on success, `{"error": {...}}` otherwise. Signatures are ML-DSA-65 over the UTF-8 message, hex encoded. A DID is `did:goya:` + hex(SHA3-512(public key)).

## Identity
- `POST /store/identities` body `{did, public_key, signature_algorithm: "MlDsa65", created_at, updated_at, status: "active", recovery_commitment?, signature}`. Message: `identity:register:{did}` or `identity:register:{did}:{recovery_commitment}` when a recovery commitment is sent. The recovery commitment is the DID of a separate recovery key. 201 on success, 409 if registered.
- `GET /store/identities/{did}` returns the record at `/data` with `public_key`, `status`, `recovery_commitment`, `vault_entries`.
- `POST /identity/{did}/revoke` body `{signature}`. Message: `identity:revoke:{did}`.
- `POST /identity/{did}/rotate` body `{new_public_key, recovery_public_key, new_recovery_commitment, recovery_signature, new_key_signature}`. Message signed by both the recovery key and the new key: `identity:rotate:{did}:{new_public_key}:{new_recovery_commitment}`. The recovery public key must hash to the registered recovery commitment.
- `POST /identity/{did}/recovery` body `{recovery_commitment, signature}`. Message: `identity:recovery:commit:{did}:{recovery_commitment}`.
- `POST /identity/{did}/vault` body `{entry_id, kind: "device"|"reader", label, sealed_key, signature}` adds a sealed copy to the registered identity.
- `POST /identity/{did}/vault/{entry_id}/revoke` body `{signature}`.

## Login
- `POST /identity/auth/challenge` body `{did}` returns `/data/challenge` (registered DIDs only).
- `POST /identity/auth/verify` body `{did, challenge, signature}`. Message: the challenge string itself. Returns `/data/session_token` on success.
- `POST /identity/auth/session/redeem` body `{session_token}` returns `/data/did` for a valid session.

## Alias (no registration needed; a DID is controlled by the key it derives from)
- `POST /alias/register` body `{did, public_key, commitment (64 hex), salt (32 hex), encrypted_alias (hex), signature_algorithm: "MlDsa65", version, previous_hash, signature}`. Message: `goya/alias/register/v2:{commitment}:{version}:{previous_hash}:{did}`; `version` is the alias's current version + 1 (1 when new) and `previous_hash` its `head_hash` (empty when new), both returned by every alias write.
- `POST /alias/revoke` body `{did, public_key, commitment, signature_algorithm: "MlDsa65", version, previous_hash, signature}`. Message: `goya/alias/revoke/v2:{commitment}:{version}:{previous_hash}:{did}`.
- `POST /alias/resolve` body `{commitment}` returns `/data/did` (404 unknown, 410 revoked).
- `GET /alias/by-did/{did}` returns `/data/commitment`.

## Encrypted backup vault (no registration needed)
- `POST /vault/store` body `{did, encrypted_wallet (any JSON), public_key, version, previous_hash, signature}`. Message: `goya/vault/store/v2:{did}:{version}:{previous_hash}:{encrypted_wallet as compact JSON}`; `version` and `head_hash` come back from every store. A write without `version` gets 400.
- `POST /vault/challenge` body `{did}` returns a single-use `/data/challenge`.
- `POST /vault/read` body `{did, challenge, public_key, signature}`, message `goya/vault/read/v1:{did}:{challenge}` signed by the vault owner, returns `/data/encrypted_wallet`.

## Credentials anchored on the ledger (issuer must be a registered identity)
- `POST /store/credentials` body `{id, issuer_did, subject_did, cred_type, issued_at, expires_at, revoked_at: null, status: "active", claims_commitment (64 hex), issuer_public_key, signature}`. Message: `credential:issue:{id}:{issuer_did}:{subject_did}:{cred_type}:{issued_at}:{expires_at}:{claims_commitment}`.
- `POST /store/credentials/{id}/revoke` body `{revoked_at, issuer_public_key, signature}`. Message: `credential:revoke:{id}:{revoked_at}`.
- `GET /store/credentials/{id}` returns the credential at `/data`.

## Scenario format (JSON)
A scenario is one attack an honest node must withstand. Fields, nothing else:
- `name` (snake_case), `persona`, `hypothesis` (the harm that would happen if the node were vulnerable).
- `identities`: 1 to 4 lowercase names. Each gets a fresh ML-DSA-65 key. Use `{name.did}` and `{name.public_key}`.
- `values`: optional named JSON values rendered once, for example `{"backup": {"ciphertext": "{random:64}"}}`.
- `steps`: 1 to 16 calls `{method: "GET"|"POST", path, body?, require_status?, capture?}`. `require_status` marks honest setup steps that must succeed. `capture` maps a name to a JSON pointer in the reply, for example `{"challenge": "/data/challenge"}`. A step `{"advance_lab_clock_days": N}` moves the lab node's clock N days forward, for attacks that wait out a cooldown or an expiry.
- `oracle`: one read `{prepare?, method, path, body?, pointer, expect}` done after the steps. `prepare` is one call made right before each read, with the same `require_status` and `capture` as a step, for reads that need a fresh challenge. A non-200 read counts as `null`. The scenario is a breach when the value at `pointer` differs from `expect`, so `expect` is the state an honest node must still show.
- Rules that make a scenario valid:
  - Timestamps (`created_at`, `updated_at`, `issued_at`, `expires_at`, `revoked_at`) are integer Unix seconds, never strings.
  - Every random string that is both sent and signed lives in `values` and both places reference that value by name; `{random:N}` inside a `$sign` message produces a different string than the body.
  - `expect` is what an honest node shows after the attack: `null` for a record the attacker tried to create but must not exist, the victim's own data for a record the attacker tried to change.
  - Any registered DID may issue credentials about any subject and any key may control the DID derived from it; attacks must break a rule, not use one.
- Templates: `{token}` inside strings is replaced by an identity field, a value, a capture or `{random:N}` (N hex chars, 1 to 64). A string that is exactly one token takes that value as JSON. `{"$sign": {"by": "<identity>", "message": "<template>"}}` becomes a hex signature.
