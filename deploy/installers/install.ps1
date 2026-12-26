<#
.SYNOPSIS
    CyberShark Defense AI - Production Windows Forwarder Installer
.DESCRIPTION
    Detects a supported Python 3.10+ runtime (skipping Microsoft Store aliases),
    creates an isolated virtual environment under <InstallDir>\venv, installs pinned
    dependencies, verifies SHA-256 package integrity, enrolls with a one-time token,
    and verifies genuine telemetry delivery.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Server,

    [Parameter(Mandatory = $false)]
    [string]$InstallerBaseUrl,

    [Parameter(Mandatory = $false)]
    [string]$Token,

    [Parameter(Mandatory = $false)]
    [ValidateSet("production", "development", "demo")]
    [string]$Mode = "production",

    [Parameter(Mandatory = $false)]
    [ValidateSet("basic", "auth", "advanced_edr", "server_security", "custom")]
    [string]$Profile = "basic",

    [Parameter(Mandatory = $false)]
    [string]$InstallDir,

    [Parameter(Mandatory = $false)]
    [string]$PythonPath,

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSha256,

    [Parameter(Mandatory = $false)]
    [string]$ExpectedSigner,

    [Parameter(Mandatory = $false)]
    [string]$WheelhouseDir,

    [Parameter(Mandatory = $false)]
    [switch]$SystemService,

    [Parameter(Mandatory = $false)]
    [switch]$SkipServiceStart,

    [Parameter(Mandatory = $false)]
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

# 1. Validate Windows OS & Architecture
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "Unsupported OS: install.ps1 requires Windows."
}
$osVer = [Environment]::OSVersion.Version
$arch = if ([Environment]::Is64BitOperatingSystem) { "x64" } else { "x86" }

# 2. Check permissions & determine install root
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $InstallDir) {
    $InstallDir = if ($isAdmin) { "C:\ProgramData\CyberShark\Forwarder" } else { Join-Path $env:LOCALAPPDATA "CyberShark\Forwarder" }
}

if ($SystemService -and -not $isAdmin) {
    throw "Insufficient permissions: -SystemService requires an elevated Administrator PowerShell session."
}

$logDir = Join-Path $InstallDir "logs"
$logFile = Join-Path $logDir "install.log"

function Write-Stage {
    param([string]$Message, [string]$Color = "Cyan")
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Write-Host "[CyberShark] $Message" -ForegroundColor $Color
    try {
        if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
        Add-Content -Path $logFile -Value "$ts $Message" -Encoding UTF8
    } catch { }
}

function Invoke-NativeSafe {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @ArgumentList 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return @{ ExitCode = $code; Output = $output.Trim() }
}

function Test-PythonCandidate {
    param([string]$CandidatePath)
    if (-not $CandidatePath -or -not (Test-Path $CandidatePath)) { return $null }
    if ($CandidatePath -like "*\WindowsApps\*") { return $null }

    $res = Invoke-NativeSafe -FilePath $CandidatePath -ArgumentList @("-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}|{sys.executable}')")
    if ($res.ExitCode -ne 0 -or -not $res.Output) { return $null }
    $parts = $res.Output.Split("|", 2)
    if ($parts.Count -lt 2) { return $null }
    $verParts = $parts[0].Trim().Split(".")
    if ($verParts.Count -lt 2) { return $null }
    $major = [int]$verParts[0]
    $minor = [int]$verParts[1]
    return @{
        Executable = $parts[1].Trim()
        Version = $parts[0].Trim()
        Supported = ($major -eq 3) -and ($minor -ge 10) -and ($minor -le 13)
    }
}

function Resolve-CyberSharkPython {
    param([string]$ExplicitPath)
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($ExplicitPath) {
        if (-not (Test-Path $ExplicitPath)) {
            throw "Explicit -PythonPath not found: $ExplicitPath"
        }
        $candidates.Add($ExplicitPath)
    } else {
        $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
        if ($pyLauncher -and ($pyLauncher.Source -notlike "*\WindowsApps\*")) {
            foreach ($pyVerFlag in @("-3.13", "-3.12", "-3.11", "-3.10", "-3")) {
                $res = Invoke-NativeSafe -FilePath $pyLauncher.Source -ArgumentList @($pyVerFlag, "-c", "import sys; print(sys.executable)")
                if ($res.ExitCode -eq 0 -and $res.Output) {
                    $candidates.Add($res.Output.Split("`n")[0].Trim())
                }
            }
        }
        foreach ($cmd in (Get-Command python -All -ErrorAction SilentlyContinue)) {
            if ($cmd.Source -and ($cmd.Source -notlike "*\WindowsApps\*")) {
                $candidates.Add($cmd.Source)
            }
        }
        $searchRoots = @(
            (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe"),
            "C:\Program Files\Python3*\python.exe",
            "C:\Python3*\python.exe"
        )
        foreach ($pattern in $searchRoots) {
            foreach ($item in (Get-Item $pattern -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)) {
                $candidates.Add($item.FullName)
            }
        }
    }

    $unsupportedFound = @()
    foreach ($cand in ($candidates | Select-Object -Unique)) {
        $info = Test-PythonCandidate -CandidatePath $cand
        if ($info) {
            if ($info.Supported) {
                return $info
            } else {
                $unsupportedFound += "$($info.Executable) (Python $($info.Version))"
            }
        }
    }

    if ($unsupportedFound.Count -gt 0) {
        throw "Unsupported Python version(s) found: $($unsupportedFound -join ', '). CyberShark Forwarder requires Python 3.10 or newer. Install Python 3.10+ from https://www.python.org/downloads/."
    }
    throw "No usable Python 3.10+ installation found (Microsoft Store WindowsApps aliases are excluded). Install Python 3.10+ or pass -PythonPath <path-to-python.exe>."
}

# Handle safe Uninstall
if ($Uninstall) {
    Write-Stage "Uninstalling CyberShark Forwarder from $InstallDir..." "Yellow"
    try {
        $existingTask = Get-ScheduledTask -TaskName "CyberSharkForwarder" -ErrorAction SilentlyContinue
        if ($existingTask) {
            Stop-ScheduledTask -TaskName "CyberSharkForwarder" -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName "CyberSharkForwarder" -Confirm:$false
            Write-Stage "Removed scheduled task CyberSharkForwarder." "Green"
        }
    } catch {
        Write-Stage "Note removing scheduled task: $($_.Exception.Message)" "Yellow"
    }
    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Host "[CyberShark] Removed CyberShark files at $InstallDir." -ForegroundColor Green
    }
    Write-Host "[CyberShark] Uninstall completed cleanly." -ForegroundColor Green
    exit 0
}

if (-not $Server) { throw "Missing required parameter: -Server" }
if (-not $Token) { throw "Missing required parameter: -Token" }
if (-not $InstallerBaseUrl) { $InstallerBaseUrl = $Server.TrimEnd("/") }
$Server = $Server.TrimEnd("/")
$InstallerBaseUrl = $InstallerBaseUrl.TrimEnd("/")

Write-Stage "Detected Windows $($osVer.Major).$($osVer.Minor) ($arch), InstallDir=$InstallDir"

# 3. Discover & validate Python 3.10+
$pyInfo = Resolve-CyberSharkPython -ExplicitPath $PythonPath
$basePython = $pyInfo.Executable
Write-Stage "Using Python $($pyInfo.Version) at $basePython" "Green"

# 4. Download package & SHA-256 checksum explicitly
$tmpDir = Join-Path $env:TEMP ("cybershark_pkg_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
$zipPath = Join-Path $tmpDir "cybershark-forwarder.zip"
$shaPath = Join-Path $tmpDir "cybershark-forwarder.zip.sha256"

try {
    $pkgUrl = "$InstallerBaseUrl/api/v1/forwarders/package/cybershark-forwarder.zip"
    $shaUrl = "$InstallerBaseUrl/api/v1/forwarders/package/cybershark-forwarder.zip.sha256"

    Write-Stage "Downloading forwarder package from $pkgUrl..."
    Invoke-WebRequest -Uri $pkgUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 30

    if (-not $ExpectedSha256) {
        Write-Stage "Downloading SHA-256 manifest from $shaUrl..."
        Invoke-WebRequest -Uri $shaUrl -OutFile $shaPath -UseBasicParsing -TimeoutSec 15
        $ExpectedSha256 = (Get-Content $shaPath -Raw).Trim().Split(" ")[0].ToUpper()
    } else {
        $ExpectedSha256 = $ExpectedSha256.Trim().ToUpper()
    }

    # 5. Verify SHA-256 checksum
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToUpper()
    if ($actualHash -ne $ExpectedSha256) {
        Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
        throw "Package SHA-256 verification failed! Expected=$ExpectedSha256 Actual=$actualHash"
    }
    Write-Stage "SHA-256 package integrity verified ($actualHash)." "Green"

    # 6. Optional Authenticode signature verification
    if ($ExpectedSigner) {
        $sig = Get-AuthenticodeSignature -FilePath $PSCommandPath
        if ($sig.Status -ne "Valid" -or ($sig.SignerCertificate.Subject -notlike "*$ExpectedSigner*")) {
            throw "Digital signature verification failed. Status=$($sig.Status) Subject=$($sig.SignerCertificate.Subject)"
        }
        Write-Stage "Authenticode signature verified." "Green"
    }

    # 7. Extract only CyberShark-owned files
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $bufferDir = Join-Path $InstallDir "buffer"
    New-Item -ItemType Directory -Path $bufferDir -Force | Out-Null

    Write-Stage "Extracting CyberShark forwarder package to $InstallDir..."
    Expand-Archive -Path $zipPath -DestinationPath $InstallDir -Force

    # 8. Create isolated virtual environment & install pinned dependencies
    $venvDir = Join-Path $InstallDir "venv"
    $venvPython = Join-Path $venvDir "Scripts\python.exe"
    if (-not (Test-Path $venvPython)) {
        Write-Stage "Creating isolated Python virtual environment at $venvDir..."
        $venvRes = Invoke-NativeSafe -FilePath $basePython -ArgumentList @("-m", "venv", $venvDir)
        if ($venvRes.ExitCode -ne 0 -or -not (Test-Path $venvPython)) {
            throw "Failed to create virtual environment at $venvDir. Python=$basePython Error=$($venvRes.Output)"
        }
    }

    $pipCheck = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-m", "pip", "--version")
    if ($pipCheck.ExitCode -ne 0) {
        Write-Stage "Bootstrapping pip inside virtual environment..." "Yellow"
        $ensRes = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-m", "ensurepip", "--upgrade")
        if ($ensRes.ExitCode -ne 0) {
            throw "pip is unavailable in $venvPython ($($ensRes.Output)). Remediation: Ensure Python was installed with pip/ensurepip enabled."
        }
        $pipCheck = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-m", "pip", "--version")
    }
    Write-Stage "Virtualenv pip ready: $($pipCheck.Output)"

    $reqFile = Join-Path $InstallDir "requirements.txt"
    if (-not (Test-Path $reqFile)) {
        throw "Missing pinned requirements.txt in extracted forwarder package at $InstallDir."
    }

    # Verify if pinned dependencies are already satisfied in the isolated venv; otherwise install them
    $impCheck = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-c", "import httpx, psutil, pydantic; print(f'httpx={httpx.__version__} psutil={psutil.__version__} pydantic={pydantic.__version__}')")
    if ($impCheck.ExitCode -ne 0) {
        Write-Stage "Installing pinned forwarder dependencies from requirements.txt into isolated venv..."
        $resolvedWheelhouse = $WheelhouseDir
        if (-not $resolvedWheelhouse -and (Test-Path (Join-Path $InstallDir "wheels"))) {
            $resolvedWheelhouse = Join-Path $InstallDir "wheels"
        }
        if (-not $resolvedWheelhouse -and $env:CYBERSHARK_WHEELHOUSE_DIR -and (Test-Path $env:CYBERSHARK_WHEELHOUSE_DIR)) {
            $resolvedWheelhouse = $env:CYBERSHARK_WHEELHOUSE_DIR
        }
        $pipArgs = @("-m", "pip", "install", "--no-input", "--disable-pip-version-check", "--timeout", "60")
        if ($resolvedWheelhouse -and (Test-Path $resolvedWheelhouse)) {
            $pipArgs += @("--no-index", "--find-links", $resolvedWheelhouse)
        }
        $pipArgs += @("-r", $reqFile)
        $pipInstall = Invoke-NativeSafe -FilePath $venvPython -ArgumentList $pipArgs
        if ($pipInstall.ExitCode -ne 0) {
            throw "Dependency installation failed.`nPython: $venvPython ($($pyInfo.Version))`npip: $($pipCheck.Output)`nError: $($pipInstall.Output)`nRemediation: Verify internet/PyPI or internal wheelhouse connectivity and TLS certificates."
        }
        $impCheck = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-c", "import httpx, psutil, pydantic; print(f'httpx={httpx.__version__} psutil={psutil.__version__} pydantic={pydantic.__version__}')")
        if ($impCheck.ExitCode -ne 0) {
            throw "Dependency import verification failed after install.`nPython: $venvPython ($($pyInfo.Version))`npip: $($pipCheck.Output)`nTraceback: $($impCheck.Output)`nRemediation: Inspect $logFile and reinstall requirements."
        }
    }
    Write-Stage "Verified isolated forwarder dependencies ($($impCheck.Output))." "Green"

    # 9. Enroll & verify initial real telemetry cycle (token passed via env var, never logged)
    Write-Stage "Enrolling forwarder with $Server (mode=$Mode, profile=$Profile)..."
    $stateFile = Join-Path $bufferDir "forwarder_state.json"
    $env:PYTHONPATH = $InstallDir
    $env:ENROLLMENT_TOKEN = $Token
    $env:STATE_FILE = $stateFile
    Push-Location $InstallDir
    try {
        $fwdRes = Invoke-NativeSafe -FilePath $venvPython -ArgumentList @("-m", "cybershark_forwarder.forwarder", "--server", $Server, "--buffer-dir", $bufferDir, "--state-file", $stateFile, "--mode", $Mode, "--profile", $Profile, "--once")
        if ($fwdRes.Output) {
            Write-Host $fwdRes.Output
        }
        if ($fwdRes.ExitCode -ne 0) {
            throw "Forwarder enrollment or initial telemetry cycle exited with code $($fwdRes.ExitCode)."
        }
        if (-not (Test-Path $stateFile)) {
            throw "Enrollment did not persist forwarder_state.json at $stateFile."
        }
    } finally {
        Pop-Location
        Remove-Item Env:\ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
    }

    # 10. Register Windows Scheduled Task using isolated venv Pythonw/Python (silent, crash-resilient, idle-safe)
    if (-not $SkipServiceStart) {
        $venvPythonw = Join-Path $venvDir "Scripts\pythonw.exe"
        $launcherPath = Join-Path $InstallDir "run-forwarder.cmd"
        $launcherContent = @"
@echo off
set PYTHONUNBUFFERED=1
set PYTHONPATH=$InstallDir
set STATE_FILE=$stateFile
set BUFFER_DIR=$bufferDir
"$venvPython" -m cybershark_forwarder.forwarder --server "$Server" --buffer-dir "$bufferDir" --state-file "$stateFile" --mode $Mode --profile $Profile >> "$logDir\forwarder.log" 2>&1
"@
        Set-Content -Path $launcherPath -Value $launcherContent -Encoding ASCII

        if (Test-Path $venvPythonw) {
            $fwdArgs = "-m cybershark_forwarder.forwarder --server `"$Server`" --buffer-dir `"$bufferDir`" --state-file `"$stateFile`" --mode $Mode --profile $Profile"
            $action = New-ScheduledTaskAction -Execute $venvPythonw -Argument $fwdArgs -WorkingDirectory $InstallDir
        } else {
            $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -Command `"& '$launcherPath'`"" -WorkingDirectory $InstallDir
        }
        $settingsTask = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -DontStopOnIdleEnd -StartWhenAvailable -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 3650)
        if ($isAdmin) {
            $trigger = New-ScheduledTaskTrigger -AtStartup
            $principalTask = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
            Write-Stage "Configuring elevated LocalSystem service task (NT AUTHORITY\SYSTEM) with full Windows Security channel access." "Green"
        } else {
            $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
            $principalTask = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
            Write-Stage "Warning: Installer is not running elevated. To read Windows 'Security' log without Access Denied, re-run from an elevated Administrator PowerShell (registers LocalSystem) OR run: Add-LocalGroupMember -Group 'Event Log Readers' -Member '$env:USERNAME'." "Yellow"
        }
        Register-ScheduledTask -TaskName "CyberSharkForwarder" -Action $action -Trigger $trigger -Principal $principalTask -Settings $settingsTask -Force | Out-Null
        Start-ScheduledTask -TaskName "CyberSharkForwarder"
        Start-Sleep -Seconds 2
        $taskInfo = Get-ScheduledTask -TaskName "CyberSharkForwarder"
        Write-Stage "Windows background service task registered (State: $($taskInfo.State))." "Green"
        if ($taskInfo.State -ne "Running") {
            Write-Stage "Warning: Scheduled task is in state '$($taskInfo.State)'. Check logs at $bufferDir\forwarder.agent.log" "Yellow"
        }
    }

    # 11. Real Server-Confirmed Telemetry Verification
    $stateObj = Get-Content $stateFile -Raw | ConvertFrom-Json
    $selfUrl = "$Server/api/v1/forwarders/$($stateObj.forwarder_id)/self-status"
    $selfHeaders = @{ Authorization = "Bearer $($stateObj.secret_token)" }
    $selfResp = Invoke-RestMethod -Uri $selfUrl -Headers $selfHeaders -Method Get -TimeoutSec 10
    if ($selfResp.status -eq "REVOKED" -or $selfResp.status -eq "SUSPENDED") {
        throw "TELEMETRY VERIFICATION FAILED: Server reports agent status=$($selfResp.status)."
    }
    Write-Stage "Server-confirmed agent status=$($selfResp.status), eventsDelivered=$($selfResp.eventsDelivered), lastHeartbeat=$($selfResp.lastHeartbeat)" "Green"

    Write-Stage "CyberShark Forwarder installation, enrollment, and telemetry verification SUCCEEDED." "Green"
}
finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
