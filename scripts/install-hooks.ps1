# Installs the pre-push git hook that runs scripts/verify.ps1 before every
# push (Windows / PowerShell; the hook itself is a bash script that delegates
# to verify.sh, which Git for Windows can run).
$root = git rev-parse --show-toplevel
$hookDir = git -C $root rev-parse --git-path hooks
New-Item -ItemType Directory -Force -Path $hookDir | Out-Null
$hook = Join-Path $hookDir "pre-push"

$content = "#!/usr/bin/env bash`nROOT=`"`$(git rev-parse --show-toplevel)`"`nexec `"`$ROOT/scripts/verify.sh`"`n"
[System.IO.File]::WriteAllText($hook, $content, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Installed pre-push hook -> $hook (runs scripts/verify.sh)"