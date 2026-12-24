#!/bin/sh
# Installs the server with compose.yaml as a user does, from an image made of target/server (scripts/package-server.sh),
# under https://localhost with a certificate from Caddy's own CA. Needs Docker. Only the port differs from an
# installation: 18443, since 443 may be taken where the test runs.
set -eu
cd "$(dirname "$0")/.."
repo="$PWD"
# A project name of its own, so that the clean-up never touches an installed server.
export ROOTPASSD_VERSION=test COMPOSE_PROJECT_NAME=rootpass-test
docker build -q -f deploy/Dockerfile -t "ghcr.io/rootcard/rootpassd:$ROOTPASSD_VERSION" target/server
dir="$(mktemp -d)"
cp deploy/compose.yaml "$dir/"
cd "$dir"

if docker compose config -q 2> /dev/null; then echo "started without a domain" >&2; exit 1; fi
printf 'ROOTPASS_DOMAIN=localhost\nROOTPASSD_MAX_STORES=3\n' > .env
printf 'services:\n  proxy:\n    ports: !override ["127.0.0.1:18443:443"]\n' > compose.override.yaml
trap 'docker compose logs; docker compose down -v; rm -rf "$dir"' EXIT
docker compose up -d

# expect <status> <curl arguments>: also waits until the servers are up.
expect() {
  want="$1"; shift
  for _ in $(seq 1 30); do
    got="$(curl -sk -o "$dir/answer" -w '%{http_code}' "$@" || true)"
    [ "$got" = "$want" ] && return
    sleep 1
  done
  echo "expected $want, got $got: $*" >&2
  exit 1
}
expect 401 https://localhost:18443/v0/stores
expect 400 -X POST https://localhost:18443/v0/challenge -d '{}'
docker compose exec -T proxy wget -qO- http://rootpassd:8788/v0/stores 2>&1 | grep -q 401
docker compose logs rootpassd | grep 'rootpassd at https://localhost '
docker compose logs rootpassd | grep 'holds 0 of 100 identities and 0 of 256 MiB'
docker inspect "$(docker compose ps -q rootpassd)" --format '{{join .Config.Env "\n"}}' | grep -x ROOTPASSD_MAX_STORES=3

# The data folder is writable, and an identity outlives the container.
address() { docker inspect "$(docker compose ps -q rootpassd)" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}:8788'; }
(cd "$repo" && TEST_ADDR="$(cd "$dir" && address)" TEST_ORIGIN=https://localhost \
  cargo test --locked -p rootpass-server --test rootpassd -- --ignored --exact an_installed_server_takes_an_identity)
docker compose up -d --force-recreate rootpassd
expect 401 https://localhost:18443/v0/stores
docker compose logs rootpassd | grep 'holds 1 of 100 identities'
docker compose cp rootpassd:/data backup
[ "$(find backup -name 'U*.json' | wc -l)" = 1 ]

# As docs/DEPLOYING.md says: `down` keeps the data, `down -v` does not, and a backup brings it back.
docker compose down
docker compose up -d
expect 401 https://localhost:18443/v0/stores
docker compose logs rootpassd | grep 'holds 1 of 100 identities'
docker compose down -v
docker compose up -d
expect 401 https://localhost:18443/v0/stores
docker compose logs rootpassd | grep 'holds 0 of 100 identities'
docker compose stop rootpassd
docker compose cp backup/. rootpassd:/data
docker compose start rootpassd
expect 401 https://localhost:18443/v0/stores
docker compose logs rootpassd | grep 'holds 1 of 100 identities'
echo "the installation works"
