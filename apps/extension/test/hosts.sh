#!/bin/sh
# CI: start the servers that test/browser.mjs needs, make a test identity and put the variables in $GITHUB_ENV.
#   sh test/hosts.sh <rootcard's target/debug> <rootpassd>
set -eu
tools="$1"
rootpassd="$2"
"$tools/examples/host" > "$RUNNER_TEMP/host.log" 2>&1 &
ROOTPASSD_PORT=8799 ROOTPASSD_DATA="$RUNNER_TEMP/rootpassd/" "$rootpassd" > "$RUNNER_TEMP/rootpassd.log" 2>&1 &
# A second server to move to ([CLI-14]).
ROOTPASSD_PORT=8798 "$rootpassd" > "$RUNNER_TEMP/rootpassd2.log" 2>&1 &
for i in $(seq 1 30); do
  curl -fsS -o /dev/null http://127.0.0.1:8787/.well-known/rootcard && curl -sS -o /dev/null http://127.0.0.1:8799/ && curl -sS -o /dev/null http://127.0.0.1:8798/ && break
  sleep 1
done
password="ci $(openssl rand -hex 16)"
mkdir -p "$RUNNER_TEMP/identity"
ROOTCARD_PASSWORD="$password" "$tools/rootcard" new --realm global --username Astra \
  --host http://127.0.0.1:8787 --dir "$RUNNER_TEMP/identity" > "$RUNNER_TEMP/new.log"
handle=$(sed -n 's/^handle: *//p' "$RUNNER_TEMP/new.log")
test -n "$handle"
echo "::add-mask::$password"
{
  echo "ROOTPASS_TEST_HOST=http://127.0.0.1:8787"
  echo "ROOTPASS_TEST_HANDLE=$handle"
  echo "ROOTPASS_TEST_PASSWORD=$password"
  echo "ROOTPASS_TEST_SERVER=http://127.0.0.1:8799"
  echo "ROOTPASS_TEST_PW_SERVER=http://127.0.0.1:8799"
  echo "ROOTPASS_TEST_PW_SERVER2=http://127.0.0.1:8798"
  echo "ROOTPASS_TEST_ROOTCARD=$tools/rootcard"
  echo "ROOTPASS_TEST_CARD=$(ls "$RUNNER_TEMP"/identity/*.card.json)"
} >> "$GITHUB_ENV"
