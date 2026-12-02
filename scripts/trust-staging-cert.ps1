#requires -Version 5.1
<#
.SYNOPSIS
  Fetches the staging pfSense web certificate and saves it as a PEM file for use as STAGING_CA_PATH
  (trust-on-first-use). It prints the SHA-256 fingerprint: COMPARE IT with the fingerprint shown in the
  pfSense UI (System > Certificates) before trusting the file.
.EXAMPLE
  .\scripts\trust-staging-cert.ps1 -TargetHost 192.168.56.10
.NOTES
  Hostname verification still applies. If the certificate has no IP SAN for the address you connect to,
  set STAGING_TLS_SERVERNAME to a name that IS in the certificate (CN/SAN), or issue a certificate with an IP SAN
  from a pfSense-managed CA (README: "Trusted TLS").
#>
[CmdletBinding()]
param(
  [string]$TargetHost = '192.168.56.10',
  [int]$Port = 443,
  [string]$OutFile = 'secrets/staging-ca.pem'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

$tcp = New-Object System.Net.Sockets.TcpClient
$tcp.Connect($TargetHost, $Port)
try {
  $callback = [System.Net.Security.RemoteCertificateValidationCallback]{ param($s, $c, $ch, $e) $true }  # capture only
  $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $callback)
  $ssl.AuthenticateAsClient($TargetHost)
  $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
} finally { $tcp.Close() }

$sha = [System.Security.Cryptography.SHA256]::Create()
$fingerprint = ([BitConverter]::ToString($sha.ComputeHash($cert.RawData))).Replace('-', ':')
$b64 = [Convert]::ToBase64String($cert.RawData)
$pem = "-----BEGIN CERTIFICATE-----`n" + (($b64 -split '(.{64})' | Where-Object { $_ }) -join "`n") + "`n-----END CERTIFICATE-----`n"

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutFile) | Out-Null
[System.IO.File]::WriteAllText((Join-Path (Get-Location) $OutFile), $pem, (New-Object System.Text.UTF8Encoding($false)))

Write-Host "Saved $OutFile" -ForegroundColor Green
Write-Host "Subject     : $($cert.Subject)"
Write-Host "Issuer      : $($cert.Issuer)"
Write-Host "Not after   : $($cert.NotAfter.ToUniversalTime().ToString('u'))"
Write-Host "SHA-256     : $fingerprint" -ForegroundColor Yellow
$san = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
if ($san) { Write-Host "SAN         : $($san.Format($false))" } else { Write-Host 'SAN         : (none) - set STAGING_TLS_SERVERNAME to the certificate CN or issue a cert with an IP SAN' -ForegroundColor Yellow }
Write-Host "`nVerify the fingerprint against the pfSense UI, then set in .env:`n  STAGING_CA_PATH=$($OutFile.Replace('\','/'))" -ForegroundColor Cyan
