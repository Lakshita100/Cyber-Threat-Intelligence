# Installs the pre-push git hook that runs scripts/verify.ps1 before every
# push (Windows / PowerShell; the hook itself is a bash script that delegates
# to verify.sh, which Git for Windows can run).
$root = git rev-parse --show-toplevel
$hookDir = git -C $root rev-parse --git-path hooks
New-Item -ItemType Directory -Force -Path $hookDir | Out-Null
$hook = Join-Path $hookDir "pre-push"

$content = @'
#!/usr/bin/env bash
ROOT="$(git rev-parse --show-toplevel)"
exec "$ROOT/scripts/verify.sh"
'@
Set-Content -Path $hook -Value $content -Encoding ascii
Write-Host "Installed pre-push hook -> $hook (runs scripts/verify.sh)"