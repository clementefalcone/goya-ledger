import contextlib
import json
import secrets
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HOME = Path("/opt/goya-receipt-probe")
VALIDATORS = (HOME / "validator_hosts").read_text().split()
RECEIPT_DEADLINE_SECS = 120
TLS = ssl.create_default_context(cafile=HOME / "mesh-ca.pem")
TLS.check_hostname = False


def log(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def call(url, body=None):
    request = urllib.request.Request(url, method="POST" if body else "GET")
    if body:
        request.add_header("Content-Type", "application/json")
        request.data = json.dumps(body).encode()
    with urllib.request.urlopen(request, timeout=30, context=TLS) as response:
        return json.load(response)["data"]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


@contextlib.contextmanager
def tunnel(validator_ip, local_port):
    process = subprocess.Popen([
        "ssh", "-N", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ExitOnForwardFailure=yes",
        "-o", "ConnectTimeout=20", "-L", f"{local_port}:127.0.0.1:8080", f"receipt-probe@{validator_ip}",
    ], stderr=subprocess.PIPE, text=True)
    url = f"https://127.0.0.1:{local_port}"
    try:
        for _ in range(40):
            if process.poll() is not None:
                raise RuntimeError(f"tunnel to {validator_ip} exited: {process.stderr.read().strip()}")
            try:
                call(f"{url}/api/v1/chain/info")
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise RuntimeError(f"tunnel to {validator_ip} did not answer in 20s")
        yield url
    finally:
        process.terminate()
        process.wait()


def notarize(node, identity):
    content_hash = secrets.token_hex(32)
    payload = f"notarize:{identity['did']}:{content_hash}"
    signature = json.loads(run(str(HOME / "goya-sign"), "sign", "ml-dsa-65", identity["private_key"], payload))["signature"]
    return call(f"{node}/api/v1/notarize", {
        "content_hash": content_hash,
        "signer": identity["did"],
        "public_key": identity["public_key"],
        "signature": signature,
        "signature_algorithm": "MlDsa65",
        "signature_level": "simple",
        "metadata": {"kind": "goya-receipt-probe"},
    })


def fetch_receipt(node, notarization_id, path):
    started = time.time()
    last_seen = "no response"
    while time.time() - started < RECEIPT_DEADLINE_SECS:
        try:
            receipt = call(f"{node}/api/v1/notarize/{notarization_id}/receipt")
            path.write_text(json.dumps(receipt))
            last_seen = f"{len(receipt['attestations'])} attestations"
            if len(receipt["attestations"]) == 4:
                break
        except Exception as error:
            last_seen = str(error)
        time.sleep(2)
    log("receipt_fetched", id=notarization_id, node=node, state=last_seen, secs=round(time.time() - started, 2))
    if not path.exists():
        raise RuntimeError(f"receipt {notarization_id} from {node}: {last_seen}")
    return time.time() - started


def main():
    identity = json.loads((HOME / "identity.json").read_text())
    hour = int(time.strftime("%H"))
    submit_node, receipt_node = VALIDATORS[hour % len(VALIDATORS)], VALIDATORS[(hour + 1) % len(VALIDATORS)]
    started = time.time()
    with tunnel(submit_node, 18080) as url:
        entry = notarize(url, identity)
    committed_secs = time.time() - started
    receipt_path = HOME / "last-receipt.json"
    receipt_path.unlink(missing_ok=True)
    with tunnel(receipt_node, 18081) as url:
        sealed_secs = fetch_receipt(url, entry["id"], receipt_path)
    verdict = subprocess.run(
        [str(HOME / "goya-verify-receipt"), str(receipt_path), str(HOME / "validator_keys"), str(HOME / "attester_keys")],
        capture_output=True, text=True,
    )
    if verdict.returncode != 0:
        log("receipt_invalid", id=entry["id"], height=entry["block_height"], verdict=verdict.stdout.strip() + verdict.stderr.strip())
        sys.exit(1)
    run("/snap/bin/aws", "cloudwatch", "put-metric-data", "--region", "us-east-1", "--namespace", "Goya",
        "--metric-name", "ReceiptVerified", "--value", "1")
    log("receipt_probe_ok", id=entry["id"], height=entry["block_height"], submit=submit_node, receipt=receipt_node,
        committed_secs=round(committed_secs, 2), sealed_after_commit_secs=round(sealed_secs, 2), verdict=verdict.stdout.strip())


if __name__ == "__main__":
    main()
