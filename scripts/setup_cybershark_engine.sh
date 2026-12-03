#!/usr/bin/env bash
# CyberShark Engine Setup Script (Linux / macOS)
# Clones official wazuh/wazuh-docker (v4.14.x single-node), enables clean JSON
# alerts/archives, generates Indexer TLS certificates, and attaches Wazuh Manager
# (:55000) and Indexer (:9200) onto the CyberShark Docker network.

set -euo pipefail

WAZUH_DOCKER_VERSION="${WAZUH_DOCKER_VERSION:-v4.14.1}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_DIR="${PROJECT_ROOT}/deployment/wazuh-docker"
SINGLE_NODE_DIR="${TARGET_DIR}/single-node"

if ! command -v git >/dev/null 2>&1; then
  echo "[CyberShark Setup] ERROR: git is required but not found in PATH." >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "[CyberShark Setup] ERROR: Docker with Compose v2 ('docker compose') is required." >&2
  exit 1
fi

mkdir -p "${PROJECT_ROOT}/deployment"

if [ ! -d "${TARGET_DIR}/.git" ]; then
  echo "[CyberShark Setup] Cloning wazuh/wazuh-docker (${WAZUH_DOCKER_VERSION})..."
  git clone https://github.com/wazuh/wazuh-docker.git -b "${WAZUH_DOCKER_VERSION}" --depth 1 "${TARGET_DIR}"
else
  echo "[CyberShark Setup] Existing wazuh-docker checkout found at ${TARGET_DIR}."
fi

# Ensure clean JSON output for alerts and full archives inside Wazuh Manager config
OSSEC_CONF="${SINGLE_NODE_DIR}/config/wazuh_cluster/wazuh_manager.conf"
if [ -f "${OSSEC_CONF}" ]; then
  if grep -q "<jsonout_output>no</jsonout_output>" "${OSSEC_CONF}"; then
    sed -i.bak 's/<jsonout_output>no<\/jsonout_output>/<jsonout_output>yes<\/jsonout_output>/g' "${OSSEC_CONF}"
  fi
  if grep -q "<logall_json>no</logall_json>" "${OSSEC_CONF}"; then
    sed -i.bak 's/<logall_json>no<\/logall_json>/<logall_json>yes<\/logall_json>/g' "${OSSEC_CONF}"
  fi
fi

cd "${SINGLE_NODE_DIR}"

CERT_FLAG="config/wazuh_indexer_ssl_certs/root-ca.pem"
if [ ! -f "${CERT_FLAG}" ]; then
  echo "[CyberShark Setup] Generating Wazuh Indexer/Manager TLS certificates..."
  docker compose -f generate-indexer-certs.yml run --rm generator
else
  echo "[CyberShark Setup] TLS certificates already present."
fi

# Create shared CyberShark network if missing
if ! docker network inspect cybershark-net >/dev/null 2>&1; then
  echo "[CyberShark Setup] Creating shared Docker network 'cybershark-net'..."
  docker network create cybershark-net
fi

# Generate Compose override attaching official Wazuh Manager + Indexer to cybershark-net
cat > "${SINGLE_NODE_DIR}/docker-compose.cybershark.yml" <<'EOF'
services:
  wazuh.indexer:
    networks:
      - default
      - cybershark-net

  wazuh.manager:
    ports:
      - "1514:1514"
      - "1515:1515"
      - "514:514/udp"
      - "127.0.0.1:55000:55000"
    networks:
      - default
      - cybershark-net

networks:
  cybershark-net:
    external: true
    name: cybershark-net
EOF

echo "[CyberShark Setup] Starting CyberShark Engine (wazuh.indexer + wazuh.manager)..."
docker compose -f docker-compose.yml -f docker-compose.cybershark.yml up -d wazuh.indexer wazuh.manager

echo "[CyberShark Setup] Complete. Set WAZUH_API_URL=https://127.0.0.1:55000 and WAZUH_INDEXER_URL=https://127.0.0.1:9200 in .env."
