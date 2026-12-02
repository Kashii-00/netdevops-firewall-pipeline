#requires -Version 5.1
<#
.SYNOPSIS
  One-time setup on the Windows management host: checks Node, installs dependencies from the lockfile, builds,
  creates .env from .env.example with freshly generated random secrets (never committed, never printed).
.NOTES
  Not executed on the machine that generated this repository (macOS). Review before running.
#>
[CmdletBinding()]
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function New-HexSecret([int]$Bytes = 48) {
  $buf = New-Object byte[] $Bytes
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($buf)
  $rng.Dispose()
  return (($buf | ForEach-Object { $_.ToString('x2') }) -join '')
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js is not installed. Install Node.js 22 LTS (>= 22.12) from https://nodejs.org/' }
$nodeVersion = (node --version).TrimStart('v')
$parts = $nodeVersion.Split('.')
if ([int]$parts[0] -lt 22 -or ([int]$parts[0] -eq 22 -and [int]$parts[1] -lt 12)) { throw "Node.js >= 22.12 is required (found v$nodeVersion)." }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is not installed (Git for Windows).' }
if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) { throw 'OpenSSH client not found. Enable the optional Windows feature "OpenSSH Client".' }
Write-Host "Node v$nodeVersion, npm $(npm --version), $(git --version)" -ForegroundColor Cyan

Write-Host 'Installing dependencies from package-lock.json (npm ci)...' -ForegroundColor Cyan
npm ci
if ($LASTEXITCODE -ne 0) { throw 'npm ci failed. If better-sqlite3 could not download a prebuilt binary, install the Visual Studio Build Tools (C++ workload) and retry.' }

if (-not $SkipBuild) {
  Write-Host 'Building pipeline, backend and frontend...' -ForegroundColor Cyan
  npm run build
  if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
}

if (-not (Test-Path '.env')) {
  $text = [System.IO.File]::ReadAllText((Join-Path (Get-Location) '.env.example'))
  $text = [regex]::Replace($text, '(?m)^SESSION_SECRET=.*$', "SESSION_SECRET=$(New-HexSecret)")
  $text = [regex]::Replace($text, '(?m)^RUNNER_CALLBACK_SECRET=.*$', "RUNNER_CALLBACK_SECRET=$(New-HexSecret)")
  [System.IO.File]::WriteAllText((Join-Path (Get-Location) '.env'), $text, (New-Object System.Text.UTF8Encoding($false)))
  Write-Host '.env created with generated SESSION_SECRET and RUNNER_CALLBACK_SECRET.' -ForegroundColor Green
  Write-Host 'EDIT .env now: PFSENSE_API_KEY, GIT_REPO_PATH, STAGING_SSH_KEY_PATH, STAGING_SSH_KNOWN_HOSTS, TLS settings.' -ForegroundColor Yellow
} else {
  Write-Host '.env already exists - left untouched.' -ForegroundColor Yellow
}

Write-Host @'

Next steps:
  1. Edit .env (see README "Configure")
  2. npm run db:migrate
  3. npm run user:create          (once per account: a requester, an approver, an administrator)
  4. npm run preflight            (read-only lab check)
  5. npm start                    (http://127.0.0.1:3000)
'@
