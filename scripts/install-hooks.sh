#!/usr/bin/env bash
# Installs the pre-push git hook that runs scripts/verify.sh before every push.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOOK_DIR="$(git -C "$ROOT" rev-parse --git-path hooks)"
HOOK="$HOOK_DIR/pre-push"

mkdir -p "$HOOK_DIR"

cat > "$HOOK" <<'EOF'
#!/usr/bin/env bash
ROOT="$(git rev-parse --show-toplevel)"
exec "$ROOT/scripts/verify.sh"
EOF

chmod +x "$HOOK"
echo "Installed pre-push hook -> $HOOK (runs scripts/verify.sh)"