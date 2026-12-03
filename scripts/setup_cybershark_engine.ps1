#Requires -Version 5.1
<#
.SYNOPSIS
    CyberShark Engine Setup Script (Windows PowerShell)
.DESCRIPTION
    Clones official wazuh/wazuh-docker (v4.14.x single-node), enables clean JSON
    alert/archive logging, generates Indexer TLS certificates, attaches
    wazuh.manager (:55000) and wazuh.indexer (:9200) onto 'cybershark-net',
    and starts both containers.
#>

param(
    [string]$WazuhDockerVersion = $(if ($env:WAZUH_DOCKER_VERSION) { $env:WAZUH_DOCKER_VERSION } else { "v4.14.1" })
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$TargetDir = Join-Path $ProjectRoot "deployment\wazuh-docker"
$SingleNodeDir = Join-Path $TargetDir "single-node"

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "[CyberShark Setup] ERROR: 'git' is required but not installed in PATH."
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "[CyberShark Setup] ERROR: Docker Desktop / Docker CLI is required but not installed in PATH."
}

$DeploymentDir = Join-Path $ProjectRoot "deployment"
if (-not (Test-Path $DeploymentDir)) {
    New-Item -ItemType Directory -Path $DeploymentDir | Out-Null
}

if (-not (Test-Path (Join-Path $TargetDir ".git"))) {
    Write-Host "[CyberShark Setup] Cloning wazuh/wazuh-docker ($WazuhDockerVersion)..."
    git clone https://github.com/wazuh/wazuh-docker.git -b $WazuhDockerVersion --depth 1 $TargetDir
} else {
    Write-Host "[CyberShark Setup] Existing wazuh-docker checkout found at $TargetDir."
}

# Enable JSON alerts & JSON archives in wazuh_manager.conf
$OssecConf = Join-Path $SingleNodeDir "config\wazuh_cluster\wazuh_manager.conf"
if (Test-Path $OssecConf) {
    $confContent = Get-Content -Path $OssecConf -Raw
    $confContent = $confContent -replace "<jsonout_output>no</jsonout_output>", "<jsonout_output>yes</jsonout_output>"
    $confContent = $confContent -replace "<logall_json>no</logall_json>", "<logall_json>yes</logall_json>"
    Set-Content -Path $OssecConf -Value $confContent -Encoding UTF8
}

Push-Location $SingleNodeDir
try {
    $CertFlag = Join-Path $SingleNodeDir "config\wazuh_indexer_ssl_certs\root-ca.pem"
    if (-not (Test-Path $CertFlag)) {
        Write-Host "[CyberShark Setup] Generating Wazuh Indexer/Manager TLS certificates..."
        docker compose -f generate-indexer-certs.yml run --rm generator
    } else {
        Write-Host "[CyberShark Setup] TLS certificates already present."
    }

    $null = docker network inspect cybershark-net 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[CyberShark Setup] Creating shared Docker network 'cybershark-net'..."
        docker network create cybershark-net | Out-Null
    }

    $OverrideFile = Join-Path $SingleNodeDir "docker-compose.cybershark.yml"
    $OverrideYaml = @"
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
"@
    Set-Content -Path $OverrideFile -Value $OverrideYaml -Encoding UTF8

    Write-Host "[CyberShark Setup] Starting CyberShark Engine (wazuh.indexer + wazuh.manager)..."
    docker compose -f docker-compose.yml -f docker-compose.cybershark.yml up -d wazuh.indexer wazuh.manager

    Write-Host "[CyberShark Setup] Complete. Set WAZUH_API_URL=https://127.0.0.1:55000 and WAZUH_INDEXER_URL=https://127.0.0.1:9200 in .env."
}
finally {
    Pop-Location
}
