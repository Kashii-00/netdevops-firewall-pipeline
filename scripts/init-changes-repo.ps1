#requires -Version 5.1
<#
.SYNOPSIS
  Prepares the DEDICATED clone that the backend commits change files into, on the protected branch.
.EXAMPLE
  .\scripts\init-changes-repo.ps1 -RemoteUrl git@github.com:YOU/netdevops-pipeline.git -Path C:\netdevops\changes-repo
.NOTES
  Use a deploy key (write access to this ONE repository) or Git Credential Manager; the application never stores tokens.
  The branch must contain the pipeline code (it is checked out on the runner at the pushed commit), so create it from
  your main branch and merge main into it when the pipeline code changes (changes-only pushes trigger the workflow).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$RemoteUrl,
  [string]$Path = 'C:\netdevops\changes-repo',
  [string]$Branch = 'netdevops-changes',
  [string]$BaseBranch = 'main'
)
$ErrorActionPreference = 'Stop'
if (Test-Path $Path) { throw "$Path already exists." }
git clone $RemoteUrl $Path
if ($LASTEXITCODE -ne 0) { throw 'clone failed' }
Set-Location $Path
git checkout -B $Branch "origin/$BaseBranch"
git push -u origin $Branch
Write-Host "`nSet in .env:`n  GIT_REPO_PATH=$($Path.Replace('\','/'))`n  GIT_REMOTE=origin`n  GIT_BRANCH=$Branch" -ForegroundColor Cyan
Write-Host 'Protect the branch in GitHub (require the service identity / maintainers only, no force pushes) - see docs/runner-setup.md.' -ForegroundColor Yellow
