#requires -Version 5.1
<#
.SYNOPSIS
  Prepares ssh for non-interactive pipeline use WITHOUT removing the key passphrase or copying the private key:
  starts the Windows OpenSSH agent, loads the passphrase-protected identity (you type the passphrase once),
  and verifies the agent holds it. Run this as the SAME Windows account that runs the portal / GitHub runner.
.EXAMPLE
  .\scripts\ssh-agent.ps1 -Key "$HOME\.ssh\netdevops_staging"
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Key)
$ErrorActionPreference = 'Stop'

$svc = Get-Service ssh-agent -ErrorAction SilentlyContinue
if (-not $svc) { throw 'The "OpenSSH Authentication Agent" service is not installed (optional Windows feature "OpenSSH Client").' }
if ($svc.Status -ne 'Running') {
  try {
    if ($svc.StartType -eq 'Disabled') { Set-Service ssh-agent -StartupType Manual }
    Start-Service ssh-agent
  } catch { throw "Could not start ssh-agent. Run this once from an elevated PowerShell: Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent`n$_" }
}
if (-not (Test-Path $Key)) { throw "Key not found: $Key" }

Write-Host 'Loading the identity into ssh-agent (enter the passphrase when asked)...' -ForegroundColor Cyan
ssh-add $Key
if ($LASTEXITCODE -ne 0) { throw 'ssh-add failed.' }
Write-Host 'Agent identities:' -ForegroundColor Cyan
ssh-add -l
Write-Host "`nNote: the GitHub runner / portal must run as THIS account, otherwise it sees a different agent. Re-run after a reboot." -ForegroundColor Yellow
