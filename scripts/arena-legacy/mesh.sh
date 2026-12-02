#!/usr/bin/env bash
set -uo pipefail
BIN="${GOYA_BIN:-target/debug/rust-bc}"
BASE="${ARENA_DIR:-/tmp/goya-arena-mesh}"
IDS=(node-1 node-2 node-3 node-4)
APIS=(18080 18082 18083 18084)
P2PS=(18181 18182 18183 18184)

pkill -f "$BIN" 2>/dev/null; sleep 1
rm -rf "$BASE"; mkdir -p "$BASE"

echo "== phase 1: generate ML-DSA validator keys =="
for i in 0 1 2 3; do
  d="$BASE/${IDS[$i]}"; mkdir -p "$d"
  STORAGE_BACKEND=memory STORAGE_PATH="$d" API_PORT=$((19000+i)) P2P_PORT=$((19100+i)) \
    NETWORK_ID=arena RUST_LOG=error "$BIN" >"$d/gen.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 60); do [ -f "$d/signing_key_mldsa65.bin" ] && break; sleep 0.3; done
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
  [ -f "$d/signing_key_mldsa65.bin" ] && echo "  ${IDS[$i]}: key ok" || echo "  ${IDS[$i]}: KEY MISSING"
done

VKEYS=""; SIGNERS=""
for i in 0 1 2 3; do
  pk=$(xxd -p -l 1952 "$BASE/${IDS[$i]}/signing_key_mldsa65.bin" | tr -d '\n')
  VKEYS+="${IDS[$i]}:$pk,"; SIGNERS+="$pk,"
done
VKEYS=${VKEYS%,}; SIGNERS=${SIGNERS%,}
VALIDATORS=$(IFS=,; echo "${IDS[*]}")
echo "== validators: $VALIDATORS =="

echo "== phase 2: launch 4-node BFT mesh =="
for i in 0 1 2 3; do
  d="$BASE/${IDS[$i]}"
  seeds=""
  for j in 0 1 2 3; do [ "$j" -ne "$i" ] && seeds+="127.0.0.1:${P2PS[$j]},"; done
  seeds=${seeds%,}
  STORAGE_BACKEND=memory STORAGE_PATH="$d" NETWORK_ID=arena ACL_MODE=permissive \
    API_PORT=${APIS[$i]} P2P_PORT=${P2PS[$i]} P2P_EXTERNAL_ADDRESS="127.0.0.1:${P2PS[$i]}" \
    BFT_VALIDATORS="$VALIDATORS" BFT_NODE_ID="${IDS[$i]}" BFT_VALIDATOR_KEYS="$VKEYS" \
    TRUSTED_BLOCK_SIGNERS="$SIGNERS" \
    SEED_NODES="$seeds" BOOTSTRAP_NODES="$seeds" \
    AUTO_DISCOVERY_INITIAL_DELAY=3 AUTO_DISCOVERY_INTERVAL=8 \
    RUST_LOG=info "$BIN" >"$d/node.log" 2>&1 &
  echo "  launched ${IDS[$i]} api=${APIS[$i]} p2p=${P2PS[$i]} pid=$!"
done
echo "== mesh launching =="
