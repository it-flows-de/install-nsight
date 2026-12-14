# install-nsight

Silent installer for the N-sight RMM Advanced Monitoring Agent (group policy package), built for unattended remote execution as SYSTEM, for example from a remote execution task of an endpoint protection console.

## How it works

1. Restricts its own directory to SYSTEM and Administrators.
2. Exits successfully without changes if an Advanced Monitoring Agent service is already present.
3. Downloads the customer installer ZIP from a password protected Nextcloud share (WebDAV, basic authentication with the share token and password).
4. Verifies the SHA256 hash of the ZIP against the expected value **before** anything is extracted or executed.
5. Extracts the ZIP and runs `agent.msi` silently, with a timeout.
6. Waits until the agent service is running. The MSI only starts the actual agent setup, so its exit code alone does not prove a successful installation.
7. Deletes the download directory (it contains the agent key) and writes everything to a log file.

The script has no config file and no secrets file. All values are passed as parameters, so the script contains no customer data and works for any number of customers and installer versions.

## Requirements

- Windows with Windows PowerShell 5.1 (included in Windows)
- Runs as SYSTEM or as a local administrator
- HTTPS access from the client to the Nextcloud server and to the RMM servers (SYSTEM does not use per-user proxy settings)
- A Nextcloud folder share (read only, password protected) that contains the installer ZIP
- The installer is the group policy package of the N-sight RMM site: a ZIP that contains `agent.msi` and `package.zip`

## Installation

The script is not installed by hand. A bootstrap command in a remote execution task downloads it from the share and verifies its SHA256 hash before it is started. The rollout is described in your internal howtos.

## Parameters

There is no config file. All parameters are required.

| Parameter | Description |
|---|---|
| `-BaseUrl` | Base URL of the Nextcloud server, starting with `https://`, without a trailing slash |
| `-Token` | Share token (the part after `/s/` in the share link) |
| `-Password` | Share password. Letters and digits only is recommended |
| `-ZipName` | File name of the installer ZIP inside the share |
| `-ZipSha256` | Expected SHA256 hash of the ZIP (64 hex characters) |

The constants at the top of the script (timeouts, log retention of 30 days, expected file names, service name pattern) are the only other settings.

## Usage

```powershell
.\Install-NSight.ps1 -BaseUrl 'https://cloud.example.org' -Token '<token>' -Password '<password>' -ZipName '<installer>.ZIP' -ZipSha256 '<64 hex characters>'
```

The script does not accept further options. `Get-Help .\Install-NSight.ps1` shows the built-in help.

Everything happens in the directory of the script:

| Path | Content |
|---|---|
| `logs\Install-NSight_<date>.log` | Run log, one file per day |
| `logs\Install-NSight_msi_<timestamp>.log` | Verbose MSI log of each installation |
| `download\` | ZIP and extracted files, deleted at the end of every run |
| `Install-NSight.lock` | Lock file that prevents parallel runs |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Agent installed, or agent service already present |
| 1 | General error |
| 2 | Missing or invalid parameter |
| 4 | Another instance is already running |
| 5 | Download failed |
| 6 | SHA256 of the ZIP does not match |
| 7 | Package content invalid (`agent.msi` or `package.zip` missing, extraction failed) |
| 8 | `msiexec` failed or timed out |
| 9 | Agent service did not reach the state Running in time |

## Monitoring

None. A run leaves a log file and the new device appears in the RMM dashboard. There is no marker file and no mail.
