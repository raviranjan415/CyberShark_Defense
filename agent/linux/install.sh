#!/usr/bin/env bash
# CyberShark Defense AI — Linux Agent Installer (Fluent Bit + CyberShark Forwarder)
# Explicitly downloads, verifies SHA-256, configures least-privilege agent, and enrolls.
set -euo pipefail

SERVER=""
INSTALLER_BASE_URL=""
TOKEN=""
INSTALL_DIR="/opt/cybershark/agent"
UNINSTALL="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server) SERVER="${2%/}"; shift 2 ;;
    --installer-url) INSTALLER_BASE_URL="${2%/}"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --uninstall) UNINSTALL="true"; shift ;;
    *) echo "[CyberShark Agent] Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "$UNINSTALL" == "true" ]]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop cybershark-forwarder 2>/dev/null || true
    systemctl disable cybershark-forwarder 2>/dev/null || true
    rm -f /etc/systemd/system/cybershark-forwarder.service
    systemctl daemon-reload || true
  fi
  rm -rf "$INSTALL_DIR"
  echo "[CyberShark Agent] Uninstalled cleanly."
  exit 0
fi

if [[ -z "$SERVER" || -z "$TOKEN" ]]; then
  echo "[CyberShark Agent] Usage: $0 --server <URL> --token <ONE_TIME_TOKEN>" >&2
  exit 1
fi
[[ -z "$INSTALLER_BASE_URL" ]] && INSTALLER_BASE_URL="$SERVER"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

curl -fsSL "$INSTALLER_BASE_URL/api/v1/forwarders/package/cybershark-forwarder.zip" -o "$TMP_DIR/cybershark-forwarder.zip"
curl -fsSL "$INSTALLER_BASE_URL/api/v1/forwarders/package/cybershark-forwarder.zip.sha256" -o "$TMP_DIR/cybershark-forwarder.zip.sha256"

EXPECTED_SHA="$(awk '{print $1}' "$TMP_DIR/cybershark-forwarder.zip.sha256")"
ACTUAL_SHA="$(sha256sum "$TMP_DIR/cybershark-forwarder.zip" | awk '{print $1}')"
if [[ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
  echo "[CyberShark Agent] SHA-256 verification failed!" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR/buffer"
python3 -m zipfile -e "$TMP_DIR/cybershark-forwarder.zip" "$INSTALL_DIR"
chmod 750 "$INSTALL_DIR" "$INSTALL_DIR/buffer"

cd "$INSTALL_DIR"
export PYTHONPATH="$INSTALL_DIR"
export ENROLLMENT_TOKEN="$TOKEN"
export STATE_FILE="$INSTALL_DIR/buffer/forwarder_state.json"
python3 -m cybershark_forwarder.forwarder --server "$SERVER" --buffer-dir "$INSTALL_DIR/buffer" --mode production --once
unset ENROLLMENT_TOKEN
echo "[CyberShark Agent] Linux installation and enrollment succeeded."
