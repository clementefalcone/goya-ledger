#!/usr/bin/env bash
set -euo pipefail

export AWS_TESTNET_PROFILE="${AWS_MAINNET_PROFILE:?set AWS_MAINNET_PROFILE to the AWS CLI profile that pays for the validators}"
source "$(dirname "$0")/../testnet/aws.sh"

ROOT="${MAINNET_ROOT:?set MAINNET_ROOT to a private directory for validator state}"
TAG=goya-mainnet
VPS_HOST=admin@162.254.32.12
VPS_IP=162.254.32.12
VPS_DATA=/var/lib/goya-node
VPS_ENV=/etc/goya-node/env
NODES=(
  "v1 sa-east-1 micro_3_1"
  "v2 us-east-1 micro_3_0"
  "v3 eu-central-1 micro_3_0"
)
SHARED_SECRETS="CHECKPOINT_HMAC_SECRET|PAIRWISE_SECRET|NOTA_ISSUER_DID"

host_of() { echo "ubuntu@$(public_ip "$1")"; }
write_private() { echo "sudo sh -c 'umask 077; cat > $1' && sudo chown root:goya $1 && sudo chmod 640 $1"; }

launch_validator() {
  local spec id region bundle
  spec=$(node_spec "$1")
  id=$(node_field "$spec" 1); region=$(node_field "$spec" 2); bundle=$(node_field "$spec" 3)
  mkdir -p "$ROOT/$id"
  aws_in "$region" lightsail get-key-pair --key-pair-name "$TAG" >/dev/null 2>&1 ||
    aws_in "$region" lightsail import-key-pair --key-pair-name "$TAG" --public-key-base64 "$(cat "$SSH_KEY.pub")" >/dev/null
  aws_in "$region" lightsail get-instance --instance-name "$TAG-$id" >/dev/null 2>&1 ||
    aws_in "$region" lightsail create-instances --instance-names "$TAG-$id" --availability-zone "${region}a" \
      --blueprint-id ubuntu_24_04 --bundle-id "$bundle" --key-pair-name "$TAG" --tags "key=project,value=$TAG" >/dev/null
  until [ "$(aws_in "$region" lightsail get-instance --instance-name "$TAG-$id" --query instance.state.name --output text)" = running ]; do sleep 5; done
  aws_in "$region" lightsail get-static-ip --static-ip-name "$TAG-$id-ip" >/dev/null 2>&1 || {
    aws_in "$region" lightsail allocate-static-ip --static-ip-name "$TAG-$id-ip" >/dev/null
    aws_in "$region" lightsail attach-static-ip --static-ip-name "$TAG-$id-ip" --instance-name "$TAG-$id" >/dev/null
  }
  aws_in "$region" lightsail get-static-ip --static-ip-name "$TAG-$id-ip" --query staticIp.ipAddress --output text > "$ROOT/$id/ip"
  echo "$region" > "$ROOT/$id/region"
}

open_port() {
  aws_in "$(cat "$ROOT/$1/region")" lightsail open-instance-public-ports --instance-name "$TAG-$1" \
    --port-info "fromPort=$2,toPort=$2,protocol=tcp,cidrs=$3/32" >/dev/null
}

open_validator_firewall() {
  local id other
  for id in $(node_ids); do
    open_port "$id" 22 "$(my_ip)"
    open_port "$id" "$P2P_PORT" "$VPS_IP"
    for other in $(node_ids); do [ "$other" = "$id" ] || open_port "$id" "$P2P_PORT" "$(public_ip "$other")"; done
  done
  for id in $(node_ids); do
    "${SSH[@]}" "$VPS_HOST" "sudo ufw allow proto tcp from $(public_ip "$id") to any port $P2P_PORT comment goya-$id >/dev/null"
  done
}

install_validator() {
  local id=$1 host
  host=$(host_of "$id")
  until "${SSH[@]}" "$host" true 2>/dev/null; do sleep 5; done
  gzip -c target/x86_64-unknown-linux-gnu/release/rust-bc > "$ROOT/rust-bc-amd64.gz"
  scp -q -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new "$ROOT/rust-bc-amd64.gz" "$host:"
  "${SSH[@]}" "$host" 'set -e
    cloud-init status --wait >/dev/null
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin goya 2>/dev/null || id goya >/dev/null
    gunzip -f rust-bc-*.gz && sudo install -m 755 rust-bc-* /usr/local/bin/rust-bc && rm -f rust-bc-*
    sudo install -d -m 700 -o goya -g goya /var/lib/goya /var/lib/goya/data
    sudo install -d -m 750 /etc/goya
    printf "STORAGE_BACKEND=rocksdb\nSTORAGE_PATH=/var/lib/goya/data\n" | '"$(write_private /etc/goya/env)"'
    sudo tee /etc/systemd/system/goya.service >/dev/null <<UNIT
[Unit]
Description=Goya ledger validator
After=network-online.target
Wants=network-online.target
[Service]
User=goya
Group=goya
WorkingDirectory=/var/lib/goya
EnvironmentFile=/etc/goya/env
ExecStart=/usr/local/bin/rust-bc '"$API_PORT"' '"$P2P_PORT"'
Restart=always
RestartSec=3
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/goya
[Install]
WantedBy=multi-user.target
UNIT
    sudo systemctl daemon-reload
    if ! sudo test -s /var/lib/goya/data/signing_key_mldsa65.bin; then
      sudo systemctl start goya
      for _ in $(seq 1 60); do sudo test -s /var/lib/goya/data/signing_key_mldsa65.bin && break; sleep 1; done
      sudo systemctl stop goya
    fi
    sudo head -c 1952 /var/lib/goya/data/signing_key_mldsa65.bin | xxd -p | tr -d "\n"' > "$ROOT/$id/pk.hex"
  [ "$(wc -c < "$ROOT/$id/pk.hex")" -eq 3904 ] || { echo "no validator key on $id" >&2; return 1; }
}

record_vps_key() {
  "${SSH[@]}" "$VPS_HOST" "sudo head -c 1952 $VPS_DATA/data/signing_key_mldsa65.bin | xxd -p | tr -d '\n'" > "$ROOT/v0.pk.hex"
  [ "$(wc -c < "$ROOT/v0.pk.hex")" -eq 3904 ]
}

address_of() { [ "$1" = v0 ] && echo "$VPS_IP:$P2P_PORT" || echo "$(public_ip "$1"):$P2P_PORT"; }
key_of() { [ "$1" = v0 ] && cat "$ROOT/v0.pk.hex" || cat "$ROOT/$1/pk.hex"; }

bft_env() {
  local id=$1 validators=() keys=() peers=() trusted=() other
  for other in v0 $(node_ids); do
    validators+=("$other")
    keys+=("$other:$(key_of "$other")")
    [ "$other" = "$id" ] && continue
    peers+=("$(address_of "$other")")
    trusted+=("$(key_of "$other")")
  done
  cat <<EOF
P2P_EXTERNAL_ADDRESS=$(address_of "$id")
BFT_NODE_ID=$id
BFT_VALIDATORS=$(joined "${validators[@]}")
BFT_VALIDATOR_KEYS=$(joined "${keys[@]}")
TRUSTED_BLOCK_SIGNERS=$(joined "${trusted[@]}")
BOOTSTRAP_NODES=$(joined "${peers[@]}")
EOF
}

write_validator_env() {
  local id=$1
  { printf "STORAGE_BACKEND=rocksdb\nSTORAGE_PATH=/var/lib/goya/data\n"
    "${SSH[@]}" "$VPS_HOST" "sudo grep -E '^($SHARED_SECRETS)=' $VPS_ENV"
    bft_env "$id"
  } | "${SSH[@]}" "$(host_of "$id")" "$(write_private /etc/goya/env)"
}

write_vps_env() {
  { "${SSH[@]}" "$VPS_HOST" "sudo grep -vE '^(P2P_EXTERNAL_ADDRESS|BFT_[A-Z_]+|TRUSTED_BLOCK_SIGNERS|BOOTSTRAP_NODES)=' $VPS_ENV"
    bft_env v0
  } | "${SSH[@]}" "$VPS_HOST" "$(write_private $VPS_ENV)"
}

cutover() {
  local stamp id snapshot
  stamp=$(date -u +%Y%m%d%H%M%S)
  snapshot="$ROOT/ledger-$stamp.tar.gz"
  record_vps_key
  scp -q "target/x86_64-unknown-linux-gnu/release/rust-bc" "$VPS_HOST:goya-node-bft"
  "${SSH[@]}" "$VPS_HOST" "set -e
    sudo cp -a $VPS_ENV /home/admin/goya-node-env.before-bft-$stamp
    sudo systemctl stop goya-node
    sudo cp -a /opt/goya-node/cerulean-node-linux-amd64 /home/admin/cerulean-node.before-bft-$stamp
    sudo install -m 755 goya-node-bft /opt/goya-node/cerulean-node-linux-amd64 && rm -f goya-node-bft
    sudo tar czf /home/admin/goya-node-data.before-bft-$stamp.tar.gz -C /var/lib goya-node
    sudo chmod 600 /home/admin/goya-node-env.before-bft-$stamp /home/admin/goya-node-data.before-bft-$stamp.tar.gz"
  "${SSH[@]}" "$VPS_HOST" "sudo tar czf - -C $VPS_DATA --exclude=data/signing_key_mldsa65.bin --exclude=data/credential_issuer_key_p256.bin data blockchain_checkpoints" > "$snapshot"
  for id in $(node_ids); do
    "${SSH[@]}" "$(host_of "$id")" 'set -e
      sudo systemctl stop goya
      sudo find /var/lib/goya -mindepth 1 -maxdepth 1 ! -name data -exec rm -rf {} +
      sudo find /var/lib/goya/data -mindepth 1 -maxdepth 1 ! -name signing_key_mldsa65.bin -exec rm -rf {} +
      sudo tar xzf - -C /var/lib/goya
      sudo chown -R goya:goya /var/lib/goya' < "$snapshot"
    write_validator_env "$id"
  done
  write_vps_env
  rm -f "$snapshot"
  "${SSH[@]}" "$VPS_HOST" 'sudo systemctl start goya-node'
  for id in $(node_ids); do "${SSH[@]}" "$(host_of "$id")" 'sudo systemctl enable --now goya'; done
}

rollback() {
  local stamp=${1:?pass the before-bft timestamp}
  "${SSH[@]}" "$VPS_HOST" "set -e
    sudo systemctl stop goya-node
    sudo install -m 640 -o root -g goya /home/admin/goya-node-env.before-bft-$stamp $VPS_ENV
    sudo install -m 755 /home/admin/cerulean-node.before-bft-$stamp /opt/goya-node/cerulean-node-linux-amd64
    sudo rm -rf $VPS_DATA && sudo tar xzf /home/admin/goya-node-data.before-bft-$stamp.tar.gz -C /var/lib
    sudo systemctl start goya-node"
  for id in $(node_ids); do "${SSH[@]}" "$(host_of "$id")" 'sudo systemctl disable --now goya' || true; done
}

heights() {
  local id
  printf 'v0 %s\n' "$("${SSH[@]}" "$VPS_HOST" 'curl -fsSk -m 5 https://127.0.0.1:8080/api/v1/chain/info || curl -fsS -m 5 http://127.0.0.1:8080/api/v1/chain/info')"
  for id in $(node_ids); do
    printf '%s %s\n' "$id" "$("${SSH[@]}" "$(host_of "$id")" 'curl -fsSk -m 5 https://127.0.0.1:8080/api/v1/chain/info || curl -fsS -m 5 http://127.0.0.1:8080/api/v1/chain/info' || echo unreachable)"
  done
}

OPS_REGION=us-east-1
TOPIC=goya-mainnet-alerts
AGE_VERSION=v1.3.2
AGE_SHA256=cbe24006683f8eb669266162894b9a522a1af52f2665fbc63a4bb032ed26ac10

backup_bucket() { echo "goya-mainnet-backups-$(aws --profile "$PROFILE" sts get-caller-identity --query Account --output text)"; }

ops_policy() {
  local id=$1 bucket
  bucket=$(backup_bucket)
  cat <<EOF
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":"cloudwatch:PutMetricData","Resource":"*","Condition":{"StringEquals":{"cloudwatch:namespace":"Goya"}}},
 {"Effect":"Allow","Action":"s3:PutObject","Resource":["arn:aws:s3:::$bucket/ledger/$id-*","arn:aws:s3:::$bucket/keys/$id-*"]}]}
EOF
}

ensure_backup_bucket() {
  local bucket
  bucket=$(backup_bucket)
  aws_in "$OPS_REGION" s3api head-bucket --bucket "$bucket" 2>/dev/null || aws_in "$OPS_REGION" s3api create-bucket --bucket "$bucket" >/dev/null
  aws_in "$OPS_REGION" s3api put-public-access-block --bucket "$bucket" \
    --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws_in "$OPS_REGION" s3api put-bucket-versioning --bucket "$bucket" --versioning-configuration Status=Enabled
  aws_in "$OPS_REGION" s3api put-bucket-lifecycle-configuration --bucket "$bucket" --lifecycle-configuration \
    '{"Rules":[{"ID":"expire-ledger","Status":"Enabled","Filter":{"Prefix":"ledger/"},"Expiration":{"Days":30},"NoncurrentVersionExpiration":{"NoncurrentDays":30}}]}'
}

ops_user() { [ "$1" = v0 ] && echo goya-mainnet-vps || echo "goya-mainnet-$1"; }

ensure_node_credentials() {
  local id=$1 host=$2 user
  user=$(ops_user "$id")
  aws_in "$OPS_REGION" iam get-user --user-name "$user" >/dev/null 2>&1 || aws_in "$OPS_REGION" iam create-user --user-name "$user" >/dev/null
  aws_in "$OPS_REGION" iam put-user-policy --user-name "$user" --policy-name goya-ops --policy-document "$(ops_policy "$id")"
  "${SSH[@]}" "$host" 'sudo test -s /root/.aws/credentials' && return 0
  aws_in "$OPS_REGION" iam create-access-key --user-name "$user" \
    --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text |
    awk '{print "[default]\naws_access_key_id = " $1 "\naws_secret_access_key = " $2}' |
    "${SSH[@]}" "$host" "sudo install -d -m 700 /root/.aws && sudo sh -c 'umask 077; cat > /root/.aws/credentials'"
}

ensure_alerts() {
  local email="${ALERT_EMAIL:?set ALERT_EMAIL to the address that receives node alerts}" topic id
  topic=$(aws_in "$OPS_REGION" sns create-topic --name "$TOPIC" --query TopicArn --output text)
  aws_in "$OPS_REGION" sns list-subscriptions-by-topic --topic-arn "$topic" --query 'Subscriptions[].Endpoint' --output text | grep -qw "$email" ||
    aws_in "$OPS_REGION" sns subscribe --topic-arn "$topic" --protocol email --notification-endpoint "$email" >/dev/null
  for id in v0 $(node_ids); do
    aws_in "$OPS_REGION" cloudwatch put-metric-alarm --alarm-name "goya-$id-down" \
      --alarm-description "Goya validator $id stopped reporting a healthy API for 5 minutes" \
      --namespace Goya --metric-name Healthy --dimensions "Name=Node,Value=$id" \
      --statistic SampleCount --period 60 --evaluation-periods 5 --threshold 1 \
      --comparison-operator LessThanThreshold --treat-missing-data breaching \
      --alarm-actions "$topic" --ok-actions "$topic"
  done
}

fetch_age() {
  local tarball="$ROOT/age-$AGE_VERSION-linux-amd64.tar.gz"
  [ -s "$tarball" ] || curl -fsSL -o "$tarball" "https://github.com/FiloSottile/age/releases/download/$AGE_VERSION/age-$AGE_VERSION-linux-amd64.tar.gz"
  echo "$AGE_SHA256  $tarball" | shasum -a 256 -c - >/dev/null
  echo "$tarball"
}

install_ops() {
  local id=$1 host=$2 data_dir=$3 service=$4 recipient bucket
  recipient=$(age-keygen -y "${BACKUP_AGE_KEY:-$HOME/.goya-backup/age-pq.key}")
  bucket=$(backup_bucket)
  "${SSH[@]}" "$host" "set -e
    tmp=\$(mktemp -d); cat > \$tmp/age.tar.gz
    echo '$AGE_SHA256  '\$tmp/age.tar.gz | sha256sum -c - >/dev/null
    tar xzf \$tmp/age.tar.gz -C \$tmp && sudo install -m 755 \$tmp/age/age /usr/local/bin/age && rm -rf \$tmp" < "$(fetch_age)"
  "${SSH[@]}" "$host" "set -e
    command -v aws >/dev/null || sudo snap install aws-cli --classic >/dev/null
    sudo tee /usr/local/bin/goya-heartbeat >/dev/null <<'SCRIPT'
#!/bin/sh
{ curl -fsSk -m 5 https://127.0.0.1:$API_PORT/api/v1/health || curl -fsS -m 5 http://127.0.0.1:$API_PORT/api/v1/health; } >/dev/null &&
  aws cloudwatch put-metric-data --region $OPS_REGION --namespace Goya --metric-name Healthy --dimensions Node=$id --value 1
SCRIPT
    sudo tee /usr/local/bin/goya-backup >/dev/null <<'SCRIPT'
#!/bin/sh
set -e
archive=/var/tmp/goya-ledger-$id.tar.gz
trap 'rm -f \$archive \$archive.age; systemctl start $service' EXIT
systemctl stop $service
tar czf \$archive -C $data_dir --exclude=data/signing_key_mldsa65.bin data blockchain_checkpoints
systemctl start $service
/usr/local/bin/age -r $recipient -o \$archive.age \$archive
aws s3 cp --region $OPS_REGION --only-show-errors \$archive.age s3://$bucket/ledger/$id-\$(date -u +%Y%m%dT%H%M%SZ).tar.gz.age
SCRIPT
    sudo chmod 755 /usr/local/bin/goya-heartbeat /usr/local/bin/goya-backup
    printf 'PATH=/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\n* * * * * root /usr/local/bin/goya-heartbeat\n' | sudo tee /etc/cron.d/goya-heartbeat >/dev/null
    for key in signing_key_mldsa65.bin attestation_key_slhdsa128s.bin; do
      sudo cat $data_dir/data/\$key | /usr/local/bin/age -r $recipient |
        sudo aws s3 cp --region $OPS_REGION --only-show-errors - s3://$bucket/keys/$id-\$key.age
    done"
}

ops() {
  local id
  ensure_backup_bucket
  ensure_alerts
  ensure_node_credentials v0 "$VPS_HOST"
  install_ops v0 "$VPS_HOST" "$VPS_DATA" goya-node
  for id in $(node_ids); do
    ensure_node_credentials "$id" "$(host_of "$id")"
    install_ops "$id" "$(host_of "$id")" /var/lib/goya goya
  done
  schedule_backup "$(host_of v1)" 20
  schedule_backup "$VPS_HOST" 50
}

schedule_backup() {
  local host=$1 minute=$2
  "${SSH[@]}" "$host" "printf 'PATH=/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\n$minute 3 * * * root /usr/local/bin/goya-backup\n' | sudo tee /etc/cron.d/goya-backup >/dev/null"
}

provision() {
  local id
  for id in $(node_ids); do launch_validator "$id"; done
  open_validator_firewall
  for id in $(node_ids); do install_validator "$id"; done
}

"$@"
