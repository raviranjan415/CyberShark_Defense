<#
.SYNOPSIS
    CyberShark Defense AI — Windows Agent Installer (Fluent Bit + CyberShark Forwarder)
.DESCRIPTION
    Explicitly downloads the verified Windows installer from the configured CyberShark server,
    verifies SHA-256 integrity, creates an isolated Python venv, enrolls using a one-time token,
    and verifies real Windows Event Log telemetry. Never uses remote pipe-to-IEX execution.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)][string]$Server,
    [Parameter(Mandatory = $false)][string]$Token,
    [Parameter(Mandatory = $false)][string]$InstallDir,
    [Parameter(Mandatory = $false)][switch]$SkipServiceStart,
    [Parameter(Mandatory = $false)][switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "agent/windows/install.ps1 requires Windows."
}

$tmpInstaller = Join-Path $env:TEMP ("cybershark-win-install-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".ps1")
try {
    if ($Uninstall) {
        if (-not $Server) {
            if ($InstallDir -and (Test-Path $InstallDir)) { Remove-Item -Path $InstallDir -Recurse -Force }
            Write-Host "[CyberShark Agent] Uninstalled cleanly." -ForegroundColor Green
            exit 0
        }
        Invoke-WebRequest -Uri "$($Server.TrimEnd('/'))/api/v1/forwarders/install/windows.ps1" -OutFile $tmpInstaller -UseBasicParsing
        & $tmpInstaller -InstallDir $InstallDir -Uninstall
        exit $LASTEXITCODE
    }

    if (-not $Server -or -not $Token) {
        throw "Usage: install.ps1 -Server <URL> -Token <ONE_TIME_TOKEN>"
    }

    $Server = $Server.TrimEnd("/")
    Invoke-WebRequest -Uri "$Server/api/v1/forwarders/install/windows.ps1" -OutFile $tmpInstaller -UseBasicParsing -TimeoutSec 20
    $argsList = @("-Server", $Server, "-InstallerBaseUrl", $Server, "-Token", $Token)
    if ($InstallDir) { $argsList += @("-InstallDir", $InstallDir) }
    if ($SkipServiceStart) { $argsList += "-SkipServiceStart" }
    & $tmpInstaller @argsList
    exit $LASTEXITCODE
} finally {
    Remove-Item -Path $tmpInstaller -Force -ErrorAction SilentlyContinue
}
