#!/usr/bin/env bash
# Stops the contract stack (up.sh) and drops its database and generated files.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
DB_PASSWORD=unused CONTRACT_TLS_DIR="$DIR/.run/tls" docker compose -f "$DIR/compose.yml" down -v --remove-orphans
rm -rf "$DIR/.run" "$DIR/.env"
