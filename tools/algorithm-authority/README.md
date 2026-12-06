# Algorithm authority

Signs algorithm quarantine orders with the SLH-DSA-SHAKE-128f authority key
whose public key is fixed in `src/crypto/quarantine.rs`. Runs on the
operator's machine; the secret key never goes to a validator.

```bash
npm ci
node sign-order.mjs --node https://<node> --key <secret-key.hex> \
  --action quarantine --algorithm Ed25519 --reason "<why>"          # dry run
node sign-order.mjs ... --submit                                   # send it
```

`--algorithm` is one of `Ed25519`, `MlDsa65`, `EcdsaP256`, `Rsa`.
`--action lift` lifts a quarantine. The tool reads the chain id and the next
sequence from `GET /api/v1/crypto/algorithms`.

`interop-vector.mjs` regenerates `tests/fixtures/algorithm_authority_noble_vector.json`,
which proves the node verifies what this tool signs.
