#!/usr/bin/env bash
# Clear historical assessment/test business data while preserving model config,
# login account/session, standards and report templates. Backs up data first.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${1:-$ROOT/data}"
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_DIR="${2:-/tmp/zhijian-data-backup-$STAMP}"

if [[ ! -d "$DATA_DIR" ]]; then
  echo "data directory not found: $DATA_DIR" >&2
  exit 1
fi

cp -a "$DATA_DIR" "$BACKUP_DIR"
echo "backup: $BACKUP_DIR"

# Business/test data files
for f in projects.json assets.json asset_runs.json evidence.json records.json reports.json \
         sessions.json audit_events.json gateway_vault.json agents.json; do
  rm -f "$DATA_DIR/$f"
done

# Runtime data directories (recreate empty dirs)
for d in evidence uploads transcripts memory tool_outputs; do
  rm -rf "$DATA_DIR/$d"
  mkdir -p "$DATA_DIR/$d"
done

# Preserved: config.json, auth.json, auth_sessions.json, standards.json, standards/,
# report_templates.json, mcp_servers.json, gateway.key, skills/
echo "cleared historical business data (config/auth/standards/templates preserved)."
echo "restart the service to reload a clean workspace."
