#!/usr/bin/env bash
# CyberShark Defense AI - Production Linux Forwarder Installer
# Explicitly downloads, verifies SHA-256, installs, enrolls, and starts systemd service.
set -euo pipefail
umask 077

SERVER=""
INSTALLER_BASE_URL=""
TOKEN=""
MODE="production"
PROFILE="basic"
INSTALL_DIR="/opt/cybershark/forwarder"
UNINSTALL="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2%/}"; shift 2 ;;
    --installer-url) INSTALLER_BASE_URL="${2%/}"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --uninstall) UNINSTALL="true"; shift ;;
    *) echo "[CyberShark] Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "$UNINSTALL" == "true" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop cybershark-forwarder 2>/dev/null || true
    systemctl disable cybershark-forwarder 2>/dev/null || true
    rm -f /etc/systemd/system/cybershark-forwarder.service
    systemctl daemon-reload || true
  fi
  echo "[CyberShark] Service removed. Installation, credentials and unsent logs retained in $INSTALL_DIR. Revoke the device in the console."
  exit 0
fi

if [[ -z "$SERVER" || -z "$TOKEN" ]]; then
  echo "[CyberShark] Usage: $0 --server <URL> --token <ONE_TIME_TOKEN>" >&2
  exit 1
fi
if [[ -z "$INSTALLER_BASE_URL" ]]; then
  INSTALLER_BASE_URL="$SERVER"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[CyberShark] python3 is required." >&2
  exit 1
fi

[[ "$INSTALL_DIR" =~ ^/[a-zA-Z0-9_./-]+$ && "$INSTALL_DIR" != *..* ]] || { echo "Choose an absolute private install directory." >&2; exit 1; }
[[ "$MODE" =~ ^(production|development|demo)$ && "$PROFILE" =~ ^(basic|auth|advanced_edr|server_security|custom)$ ]] || { echo "Invalid mode or profile." >&2; exit 1; }
for base in "$SERVER" "$INSTALLER_BASE_URL"; do
  [[ "$base" =~ ^https?://[a-zA-Z0-9._:/~-]+$ ]] || { echo "Invalid receiver or installer URL." >&2; exit 1; }
done
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

PKG_URL="$INSTALLER_BASE_URL/api/v1/forwarders/package/cybershark-forwarder.zip"
SHA_URL="$INSTALLER_BASE_URL/api/v1/forwarders/package/cybershark-forwarder.zip.sha256"

echo "[CyberShark] Downloading forwarder package from $PKG_URL..."
curl -fsSL "$PKG_URL" -o "$TMP_DIR/cybershark-forwarder.zip"
curl -fsSL "$SHA_URL" -o "$TMP_DIR/cybershark-forwarder.zip.sha256"

EXPECTED_SHA="$(awk '{print $1}' "$TMP_DIR/cybershark-forwarder.zip.sha256")"
ACTUAL_SHA="$(sha256sum "$TMP_DIR/cybershark-forwarder.zip" | awk '{print $1}')"
if [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
  echo "[CyberShark] SHA-256 verification failed!" >&2
  exit 1
fi
echo "[CyberShark] SHA-256 verified ($ACTUAL_SHA)."

mkdir -p "$INSTALL_DIR/buffer"
python3 -m zipfile -e "$TMP_DIR/cybershark-forwarder.zip" "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR" "$INSTALL_DIR/buffer"

python3 -m venv "$INSTALL_DIR/venv" || { echo "Install python3-venv and retry." >&2; exit 1; }
"$INSTALL_DIR/venv/bin/python" -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"

cd "$INSTALL_DIR"
export PYTHONPATH="$INSTALL_DIR"
export ENROLLMENT_TOKEN="$TOKEN"
export STATE_FILE="$INSTALL_DIR/buffer/forwarder_state.json"
"$INSTALL_DIR/venv/bin/python" -m cybershark_forwarder.forwarder --server "$SERVER" --buffer-dir "$INSTALL_DIR/buffer" --mode "$MODE" --profile "$PROFILE" --once
unset ENROLLMENT_TOKEN

if [[ $EUID -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
  cat >/etc/systemd/system/cybershark-forwarder.service <<EOF
[Unit]
Description=CyberShark Defense AI Telemetry Forwarder
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
Environment=PYTHONPATH=$INSTALL_DIR
UMask=0077
ExecStart=$INSTALL_DIR/venv/bin/python -m cybershark_forwarder.forwarder --server $SERVER --buffer-dir $INSTALL_DIR/buffer --mode $MODE --profile $PROFILE
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable cybershark-forwarder
  systemctl restart cybershark-forwarder
  systemctl is-active --quiet cybershark-forwarder
  echo "[CyberShark] systemd service cybershark-forwarder is active."
fi

echo "[CyberShark] Forwarder installation and enrollment SUCCEEDED."
