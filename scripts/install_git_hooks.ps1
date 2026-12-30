<#
.SYNOPSIS
    Installs a local Git post-commit hook that optionally auto-pushes to origin main.
#>
$RepoRoot = Split-Path -Parent $PSScriptRoot
$HookPath = Join-Path $RepoRoot ".git\hooks\post-commit"

$HookContent = @'
#!/bin/sh
# Auto-push to origin main after local commit when NOTSOSAD_AUTOPUSH=1
if [ "${NOTSOSAD_AUTOPUSH:-0}" = "1" ]; then
    echo "[post-commit] Pushing to origin main..."
    git push origin main || echo "[post-commit] Push failed; check credentials."
fi
'@

Set-Content -Path $HookPath -Value $HookContent -Encoding UTF8
Write-Host "Installed post-commit hook at $HookPath" -ForegroundColor Green
Write-Host "Set `$env:NOTSOSAD_AUTOPUSH = '1' in your shell to enable automatic push on every git commit."
