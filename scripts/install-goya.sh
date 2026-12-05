#!/usr/bin/env bash
# Install Goya Ledger node — single binary, zero dependencies.
#
# Usage:
#   sudo RELEASE_URL=https://your-host/releases/latest/goya-node-linux-amd64 ./install-goya.sh
#   sudo LOCAL_BINARY=./dist/goya-node-linux-amd64 ./install-goya.sh
#
# What it does:
#   1. Installs the binary (from RELEASE_URL or LOCAL_BINARY)
#   2. Creates a systemd service
#   3. Starts the node
#
# Requirements: Linux x86_64, curl (if using RELEASE_URL), systemd

set -euo pipefail

RELEASE_URL="${RELEASE_URL:-}"
LOCAL_BINARY="${LOCAL_BINARY:-}"
INSTALL_DIR="/usr/local/bin"
DATA_DIR="/var/lib/goya"
SERVICE_USER="goya"
BINARY="goya-node"

echo "=== Goya Ledger Installer ==="

ARCH=$(uname -m)
if [[ "$ARCH" != "x86_64" ]]; then
    echo "ERROR: Only x86_64 supported. Got: $ARCH"
    exit 1
fi

if [[ $EUID -ne 0 ]]; then
    echo "Run as root: sudo $0"
    exit 1
fi

if [[ -n "$LOCAL_BINARY" ]]; then
    if [[ ! -f "$LOCAL_BINARY" ]]; then
        echo "ERROR: LOCAL_BINARY not found: $LOCAL_BINARY"
        exit 1
    fi
    echo "Installing from local binary: $LOCAL_BINARY"
    cp "$LOCAL_BINARY" "$INSTALL_DIR/$BINARY"
elif [[ -n "$RELEASE_URL" ]]; then
    echo "Downloading binary from $RELEASE_URL..."
    curl -fSL "$RELEASE_URL" -o "$INSTALL_DIR/$BINARY"
else
    echo "ERROR: Set RELEASE_URL or LOCAL_BINARY."
    echo "  Example: sudo LOCAL_BINARY=./dist/goya-node-linux-amd64 $0"
    exit 1
fi

chmod +x "$INSTALL_DIR/$BINARY"
echo "  Installed: $INSTALL_DIR/$BINARY"

if ! id "$SERVICE_USER" &>/dev/null; then
    useradd -r -s /bin/false -d "$DATA_DIR" "$SERVICE_USER"
fi
mkdir -p "$DATA_DIR"
chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"

cat > /etc/systemd/system/goya-node.service <<EOF
[Unit]
Description=Goya Ledger Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
ExecStart=$INSTALL_DIR/$BINARY
WorkingDirectory=$DATA_DIR
Restart=on-failure
RestartSec=5

# Environment — customize in /etc/goya/node.env
EnvironmentFile=-/etc/goya/node.env

# Defaults
Environment=BIND_ADDR=0.0.0.0
Environment=API_PORT=8080
Environment=P2P_PORT=8081
Environment=STORAGE_BACKEND=rocksdb
Environment=STORAGE_PATH=/var/lib/goya/rocksdb
Environment=ACL_MODE=permissive
Environment=SIGNING_ALGORITHM=ml-dsa-65
Environment=RUST_LOG=info

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF

mkdir -p /etc/goya
if [[ ! -f /etc/goya/node.env ]]; then
    cat > /etc/goya/node.env <<'ENVEOF'
# Goya Ledger configuration
# Uncomment and edit as needed.
#
# NETWORK_ID=mainnet
# ORG_ID=my-org
# ACL_MODE=strict
# BOOTSTRAP_NODES=10.0.1.10:8081,10.0.1.11:8081
ENVEOF
    echo "  Config: /etc/goya/node.env"
fi

systemctl daemon-reload
systemctl enable goya-node
systemctl start goya-node

echo ""
echo "=== Goya Ledger installed ==="
echo "  Status:  systemctl status goya-node"
echo "  Logs:    journalctl -u goya-node -f"
echo "  Config:  /etc/goya/node.env"
echo "  Data:    $DATA_DIR"
echo "  API:     http://localhost:8080/api/v1/health"
