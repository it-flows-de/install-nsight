<#
.SYNOPSIS
    Silently installs the N-sight RMM Advanced Monitoring Agent from a group policy package.
.DESCRIPTION
    Downloads the site installation package (group policy variant: a ZIP containing
    agent.msi and package.zip) from a password protected Nextcloud share, verifies its
    SHA256 hash, extracts it, runs agent.msi silently and waits until the agent service
    is running.

    Meant to be started by a remote execution tool (for example an ESET PROTECT "run
    command" task) as SYSTEM, without any logged on user. All values are passed as
    parameters, nothing customer specific is stored in this script, and there is no
    config or secrets file.

    Everything happens in the script directory:
      logs\      run logs and MSI logs (rotated by this script)
      download\  package ZIP and extracted files, deleted at the end of every run
                 because they contain the agent key
    The script directory is restricted to SYSTEM and Administrators at startup.

    If an agent service is already present, nothing is changed and the exit code is 0.

    Author:     flo.alt@it-flows.de
    Date:       2026-12-14
    Requires:   Windows PowerShell 5.1, runs as SYSTEM (or local administrator)
    Exit codes: 0 ok (installed or already present) | 1 error | 2 usage
                4 already running | 5 download failed | 6 SHA256 mismatch
                7 package content invalid | 8 msiexec failed or timed out
                9 agent service not running in time
                (3 is not used: there is no config or secrets file)
.PARAMETER BaseUrl
    Base URL of the Nextcloud server, for example https://cloud.example.org
.PARAMETER Token
    Share token (the part after /s/ in the share link).
.PARAMETER Password
    Share password.
.PARAMETER ZipName
    File name of the package ZIP inside the share.
.PARAMETER ZipSha256
    Expected SHA256 hash of the package ZIP (64 hex characters).
.EXAMPLE
    .\Install-NSight.ps1 -BaseUrl 'https://cloud.example.org' -Token 'abc123' -Password 'secret' -ZipName 'AGENT_PACKAGE_GP.ZIP' -ZipSha256 '<64 hex characters>'
#>
# ScriptType: bootstrap
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$BaseUrl,
    [string]$Token,
    [string]$Password,
    [string]$ZipName,
    [string]$ZipSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$Version = '1.0.0'

# --- Settings: constants instead of a config file (one-off script, see header) ---
$LogRetentionDays   = 30                        # run logs older than this are deleted at startup
$DownloadTimeoutSec = 600                       # max. time for the package download
$MsiTimeoutSec      = 600                       # max. time for msiexec
$ServiceWaitSec     = 300                       # max. time to wait for the agent service after msiexec
$MsiName            = 'agent.msi'               # expected file inside the package ZIP
$PayloadName        = 'package.zip'             # expected file inside the package ZIP (needed by the MSI)
$ServicePattern     = 'Advanced Monitoring Agent*'  # matches the normal and the GP service name

# All paths are derived from the script directory, nothing is hardcoded.
$ScriptDir  = $PSScriptRoot
$ScriptName = [System.IO.Path]::GetFileNameWithoutExtension($PSCommandPath)
$LogDir     = Join-Path $ScriptDir 'logs'
$WorkDir    = Join-Path $ScriptDir 'download'
$LockPath   = Join-Path $ScriptDir "$ScriptName.lock"

$Utf8NoBom         = New-Object System.Text.UTF8Encoding($false)
$script:LogFile    = $null
$script:LockStream = $null

# Write one log line with timestamp and level.
# Before the log file is set up, fall back to stderr.
function Write-Log {
    param([string]$Level, [string]$Message)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogFile) {
        [System.IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine, $Utf8NoBom)
    } else {
        [Console]::Error.WriteLine($line)
    }
}

# Abort with a defined exit code (picked up in the catch block)
function Stop-Script {
    param([int]$Code, [string]$Message)
    $ex = New-Object System.Exception($Message)
    $ex.Data['ExitCode'] = $Code
    throw $ex
}

# Remove inherited rights and allow only SYSTEM and Administrators (by SID, names are localized).
# The package contains the agent key and the script runs as SYSTEM, so normal users
# must neither read nor change anything in this directory.
function Set-RestrictedAcl {
    param([string]$Path)
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Script 1 "icacls failed on $Path (exit $LASTEXITCODE)" }
}

# Return all services that belong to the Advanced Monitoring Agent (empty array if none)
function Get-AgentService {
    return @(Get-Service | Where-Object {
        $_.Name -like $ServicePattern -or $_.DisplayName -like $ServicePattern
    })
}

# Download one file from a Nextcloud share via WebDAV (basic auth: share token + password).
# The credentials are only sent as a header and never written to the log.
function Get-ShareFile {
    param([string]$Url, [string]$User, [string]$Pass, [string]$OutFile, [int]$TimeoutSec)
    $auth = [Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("${User}:${Pass}"))
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -Headers @{ Authorization = "Basic $auth" } `
            -OutFile $OutFile -TimeoutSec $TimeoutSec
    } catch {
        Stop-Script 5 "Download failed: $($_.Exception.Message)"
    }
    if (-not (Test-Path -LiteralPath $OutFile -PathType Leaf) -or (Get-Item -LiteralPath $OutFile).Length -eq 0) {
        Stop-Script 5 'Download failed: file is missing or empty'
    }
}

# Run msiexec with a timeout and return its exit code.
# Uses the 64-bit msiexec even if this PowerShell is a 32-bit process.
function Invoke-MsiExec {
    param([string]$Arguments, [int]$TimeoutSec)
    $sysDir = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $sysDir = 'Sysnative' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName        = Join-Path $env:SystemRoot "$sysDir\msiexec.exe"
    $psi.Arguments       = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow  = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        & taskkill.exe /PID $proc.Id /T /F | Out-Null
        Stop-Script 8 "msiexec did not finish within $TimeoutSec seconds and was stopped"
    }
    return $proc.ExitCode
}

$exitCode = 0
try {
    # --- Restrict the script directory before anything is stored in it ---
    Set-RestrictedAcl -Path $ScriptDir

    # --- Log setup and rotation (one file per day, old files are deleted) ---
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    $script:LogFile = Join-Path $LogDir ("{0}_{1}.log" -f $ScriptName, (Get-Date -Format 'yyyy-MM-dd'))
    Get-ChildItem -LiteralPath $LogDir -Filter "${ScriptName}_*.log" |
        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$LogRetentionDays) } |
        Remove-Item -Force

    Write-Log 'INFO' "START (version $Version)"
    Write-Log 'INFO' 'Script directory restricted to SYSTEM and Administrators'

    # --- Check parameters (never log the password) ---
    $missing = @()
    if ([string]::IsNullOrWhiteSpace($BaseUrl))   { $missing += 'BaseUrl' }
    if ([string]::IsNullOrWhiteSpace($Token))     { $missing += 'Token' }
    if ([string]::IsNullOrWhiteSpace($Password))  { $missing += 'Password' }
    if ([string]::IsNullOrWhiteSpace($ZipName))   { $missing += 'ZipName' }
    if ([string]::IsNullOrWhiteSpace($ZipSha256)) { $missing += 'ZipSha256' }
    if ($missing.Count -gt 0) { Stop-Script 2 ('Missing parameter(s): ' + ($missing -join ', ')) }
    if ($BaseUrl -notmatch '^https://') { Stop-Script 2 'BaseUrl must start with https://' }
    if ($ZipSha256 -notmatch '^[0-9a-fA-F]{64}$') { Stop-Script 2 'ZipSha256 must be 64 hex characters' }

    # --- Prevent parallel runs: open the lock file exclusively ---
    try {
        $script:LockStream = [System.IO.File]::Open($LockPath, 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [System.IO.IOException] {
        Stop-Script 4 'Another instance is already running'
    }

    # --- Nothing to do if the agent is already installed ---
    $existing = @(Get-AgentService)
    foreach ($svc in $existing) {
        Write-Log 'INFO' "Agent service already present: '$($svc.Name)' ($($svc.Status)), nothing to do"
    }
    if ($existing.Count -eq 0) {

        # --- Download the package (start with a clean work directory) ---
        if (Test-Path -LiteralPath $WorkDir) { Remove-Item -LiteralPath $WorkDir -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
        $zipPath = Join-Path $WorkDir 'package-download.zip'
        $url     = $BaseUrl.TrimEnd('/') + '/public.php/webdav/' + [Uri]::EscapeDataString($ZipName)
        Write-Log 'INFO' "Downloading $ZipName"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Get-ShareFile -Url $url -User $Token -Pass $Password -OutFile $zipPath -TimeoutSec $DownloadTimeoutSec
        Write-Log 'INFO' ("Download complete ({0} bytes)" -f (Get-Item -LiteralPath $zipPath).Length)

        # --- Verify integrity before anything is extracted or executed ---
        $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
        if ($actual -ine $ZipSha256) {
            Stop-Script 6 "SHA256 mismatch: expected $ZipSha256, got $actual"
        }
        Write-Log 'INFO' 'SHA256 verified'

        # --- Extract and check the content ---
        $extractDir = Join-Path $WorkDir 'package'
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $extractDir)
        } catch {
            Stop-Script 7 "Extraction failed: $($_.Exception.Message)"
        }
        $msiPath = Join-Path $extractDir $MsiName
        foreach ($name in @($MsiName, $PayloadName)) {
            if (-not (Test-Path -LiteralPath (Join-Path $extractDir $name) -PathType Leaf)) {
                Stop-Script 7 "Package does not contain $name"
            }
        }
        Write-Log 'INFO' 'Package extracted'

        # --- Install silently (the MSI needs package.zip next to it) ---
        $msiLog   = Join-Path $LogDir ("{0}_msi_{1}.log" -f $ScriptName, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $msiArgs  = '/i "{0}" /qn /norestart /l*v "{1}"' -f $msiPath, $msiLog
        Write-Log 'INFO' "Running msiexec (MSI log: $msiLog)"
        $msiExit = Invoke-MsiExec -Arguments $msiArgs -TimeoutSec $MsiTimeoutSec
        # 0 = success, 3010 = success but reboot required (suppressed by /norestart)
        if ($msiExit -ne 0 -and $msiExit -ne 3010) {
            Stop-Script 8 "msiexec failed with exit code $msiExit"
        }
        Write-Log 'INFO' "msiexec finished with exit code $msiExit"

        # --- The MSI only starts the real agent setup: wait until the service runs ---
        Write-Log 'INFO' "Waiting up to $ServiceWaitSec seconds for the agent service"
        $deadline = (Get-Date).AddSeconds($ServiceWaitSec)
        $running  = $null
        while ((Get-Date) -lt $deadline) {
            $running = @(Get-AgentService | Where-Object { $_.Status -eq 'Running' })
            if ($running.Count -gt 0) { break }
            Start-Sleep -Seconds 5
        }
        if (-not $running -or $running.Count -eq 0) {
            Stop-Script 9 "Agent service did not reach state Running within $ServiceWaitSec seconds"
        }
        Write-Log 'INFO' "Agent service running: '$($running[0].Name)'. Installation successful"
    }
}
catch {
    $exitCode = 1
    if ($_.Exception.Data.Contains('ExitCode')) { $exitCode = [int]$_.Exception.Data['ExitCode'] }
    Write-Log 'ERROR' $_.Exception.Message
}
finally {
    # The work directory contains the agent key: always remove it
    if (Test-Path -LiteralPath $WorkDir) {
        try {
            Remove-Item -LiteralPath $WorkDir -Recurse -Force
            Write-Log 'INFO' 'Work directory removed'
        } catch {
            Write-Log 'WARN' "Could not remove ${WorkDir}: $($_.Exception.Message)"
        }
    }
    if ($script:LockStream) { $script:LockStream.Dispose() }
    Write-Log 'INFO' "END (exit $exitCode)"
}
exit $exitCode
