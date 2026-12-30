<#
.SYNOPSIS
    Automated Git stage, commit, and push watcher for Team NotSoSad CTF Repository.
.DESCRIPTION
    Watches D:\NotSoSad_CTF for file changes (ignoring .git, node_modules, dist),
    debounces edits, and automatically stages, commits, and pushes to origin/main.
.PARAMETER Once
    Run a single stage/commit/push cycle and exit.
.PARAMETER DryRun
    Show what would be committed/pushed without mutating git history or pushing.
.PARAMETER IntervalSeconds
    Polling interval in seconds when running in watch mode (default: 10).
#>
param(
    [switch]$Once,
    [switch]$DryRun,
    [int]$IntervalSeconds = 10
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Invoke-GitSync {
    $status = git status --porcelain
    if ([string]::IsNullOrWhiteSpace($status)) {
        return $false
    }

    $changedLines = ($status -split "`n" | Where-Object { $_.Trim() -ne "" })
    $count = $changedLines.Count
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $summary = (($changedLines | Select-Object -First 3 | ForEach-Object { $_.Trim() -replace '"', '' }) -join "; ")
    if ($count -gt 3) {
        $summary += " (+$($count - 3) more)"
    }
    $commitMsg = "chore(auto-sync): $count file(s) updated [$timestamp] - $summary"

    if ($DryRun) {
        Write-Host "[DRY-RUN] Would stage & commit: $commitMsg" -ForegroundColor Yellow
        return $true
    }

    Write-Host "[SYNC] Staging $count change(s)..." -ForegroundColor Cyan
    git add -A

    git commit -m $commitMsg
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "git commit failed or nothing to commit."
        return $false
    }

    Write-Host "[SYNC] Pushing to origin main..." -ForegroundColor Cyan
    git push origin main
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "git push failed. Check your GitHub credentials / remote access."
        return $false
    }

    Write-Host "[SYNC] Pushed successfully at $timestamp." -ForegroundColor Green
    return $true
}

if ($Once) {
    $didSync = Invoke-GitSync
    if (-not $didSync) {
        Write-Host "[SYNC] Working tree is clean." -ForegroundColor DarkGray
    }
    exit 0
}

Write-Host "=== Team NotSoSad Auto-Sync Watcher ===" -ForegroundColor Magenta
Write-Host "Repository : $RepoRoot"
Write-Host "Remote     : origin/main"
Write-Host "Interval   : ${IntervalSeconds}s (Ctrl+C to stop)"
if ($DryRun) { Write-Host "Mode       : DRY-RUN" -ForegroundColor Yellow }

while ($true) {
    try {
        Invoke-GitSync | Out-Null
    }
    catch {
        Write-Warning "Sync error: $_"
    }
    Start-Sleep -Seconds $IntervalSeconds
}
