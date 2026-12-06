#!/usr/bin/env bash
# Starts a fresh maintainerd-auth (compose.yml) and seeds it (seed.mjs) for the
# contract tests (ECO-027). Every key, password and token is generated here for
# this run; nothing is read from the repository or from CI secrets.
#
#   contract/up.sh [env-out-file]   # appends to it; default: contract/.env (git-ignored, rewritten)
#   set -a; . contract/.env; set +a # then run the contract tests
#   contract/down.sh                # stop it and drop the database
#
# Needs docker (with compose), openssl and node >= 18.
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-}"
if [ -z "$OUT" ]; then OUT="$DIR/.env" && : > "$OUT"; fi
RUN="$DIR/.run"
mkdir -p "$RUN"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$RUN/jwt.pem" 2>/dev/null
export JWT_PRIVATE_KEY="$(cat "$RUN/jwt.pem")"
export JWT_PUBLIC_KEY="$(openssl pkey -in "$RUN/jwt.pem" -pubout)"
export DB_PASSWORD="$(openssl rand -hex 16)"
export APP_ENCRYPTION_KEY="$(openssl rand -hex 16)"
export HMAC_SECRET_KEY="$(openssl rand -hex 32)"
export SETUP_BOOTSTRAP_TOKEN="$(openssl rand -hex 24)"

compose() { docker compose -f "$DIR/compose.yml" "$@"; }
compose down -v --remove-orphans >/dev/null 2>&1 || true # the seed needs an empty database
if ! compose up -d --wait --wait-timeout 180; then
  compose logs auth >&2
  exit 1
fi

node "$DIR/seed.mjs" "$OUT" "$RUN/pkjwt.pem"
echo "contract env written to $OUT"
