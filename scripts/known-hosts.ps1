#requires -Version 5.1
<#
.SYNOPSIS
  Adds the lab VMs to the dedicated known_hosts file used by the pipeline (StrictHostKeyChecking=yes).
  Shows each host key fingerprint and asks you to confirm it matches the VM (compare on the VM console with:
  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub).
#>
[CmdletBinding()]
param(
  [string[]]$Hosts = @('10.10.10.10', '10.10.20.10'),
  [string]$KnownHosts = "$HOME\.ssh\netdevops_known_hosts"
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $KnownHosts) | Out-Null
foreach ($h in $Hosts) {
  Write-Host "`n== $h ==" -ForegroundColor Cyan
  $scan = cmd.exe /c "ssh-keyscan -t ed25519 $h 2>NUL"
  if (-not $scan) { Write-Warning "No ed25519 host key received from $h (is SSH reachable through the pfSense route?)"; continue }
  $tmp = New-TemporaryFile
  try {
    Set-Content -Path $tmp -Value $scan -Encoding ascii
    ssh-keygen -lf $tmp
    $answer = Read-Host "Does this fingerprint match the VM's own host key? (yes/no)"
    if ($answer -eq 'yes') {
      Add-Content -Path $KnownHosts -Value $scan -Encoding ascii
      Write-Host "Added to $KnownHosts" -ForegroundColor Green
    } else { Write-Host 'Skipped.' -ForegroundColor Yellow }
  } finally { Remove-Item $tmp -Force }
}
Write-Host "`nSet STAGING_SSH_KNOWN_HOSTS=$($KnownHosts.Replace('\','/')) in .env" -ForegroundColor Cyan
