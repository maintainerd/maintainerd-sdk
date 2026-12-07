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

# Mutual TLS for auth's gRPC listener (ECO-041): a throwaway CA, the server
# certificate for localhost and the client certificate the tests present.
TLS="$RUN/tls"
mkdir -p "$TLS"
cert() { # name, subject, extensions
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" \
    -keyout "$TLS/$1-key.pem" -out "$TLS/$1.csr" 2>/dev/null
  openssl x509 -req -in "$TLS/$1.csr" -CA "$TLS/ca.pem" -CAkey "$TLS/ca-key.pem" -CAcreateserial \
    -days 1 -out "$TLS/$1.pem" -extfile <(printf '%s\n' "$3") 2>/dev/null
}
openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=contract-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
  -keyout "$TLS/ca-key.pem" -out "$TLS/ca.pem" 2>/dev/null
cert server localhost "subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth"
cert client contract-core "extendedKeyUsage=clientAuth"
chmod 0644 "$TLS/server-key.pem" # read by the image's nonroot user; a throwaway key
export CONTRACT_TLS_DIR="$TLS"

compose() { docker compose -f "$DIR/compose.yml" "$@"; }
compose down -v --remove-orphans >/dev/null 2>&1 || true # the seed needs an empty database
if ! compose up -d --wait --wait-timeout 180; then
  compose logs auth >&2
  exit 1
fi

node "$DIR/seed.mjs" "$OUT" "$RUN/pkjwt.pem" "$RUN/control.pem"
{
  echo "MAINTAINERD_CONTRACT_GRPC_ADDR=localhost:50051"
  echo "MAINTAINERD_CONTRACT_GRPC_CA_FILE=$TLS/ca.pem"
  echo "MAINTAINERD_CONTRACT_GRPC_CERT_FILE=$TLS/client.pem"
  echo "MAINTAINERD_CONTRACT_GRPC_KEY_FILE=$TLS/client-key.pem"
} >> "$OUT"
echo "contract env written to $OUT"
