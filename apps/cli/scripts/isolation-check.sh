#!/usr/bin/env bash
# What an agent can reach with the experimental broker, checked with two real
# OS users in a throwaway container. The host's users, stores and keyring are
# not involved, and the container has no network.
#
#   scripts/isolation-check.sh <linux vaultly binary> [image]
#
# The image needs the C library the binary was built for (default ubuntu:24.04).
set -euo pipefail

binary=$(realpath -- "${1:?usage: isolation-check.sh <linux vaultly binary> [image]}")
image=${2:-ubuntu:24.04}

exec docker run --rm -i --network none \
  --mount "type=bind,src=$binary,dst=/usr/local/bin/vaultly,readonly" \
  "$image" bash -s <<'CONTAINER'
set -euo pipefail
password=container-only-password
marker=container-marker-5d1f
store=/var/lib/vaultly
socket=/run/vaultly/mcp.sock
failed=0

useradd --system --create-home vaultly
useradd --create-home agent
useradd --create-home stranger
install -d -o vaultly -m 700 "$store"
install -d -o vaultly -m 755 /run/vaultly
printf '%s\n' "$password" > /root/password

as() { runuser -u "$1" -- env -i HOME="/home/$1" PATH=/usr/local/bin:/usr/bin:/bin "${@:2}"; }
owner() { as vaultly VAULTLY_DIR="$store" VAULTLY_MASTER_PASSWORD="$password" "$@"; }
call() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$1" "$2"; }

# check <what> <yes|no|refused> <command...>: does the command succeed?
# "refused" also needs the operating system to be the one that says no.
check() {
  local what=$1 expected=$2 got=no
  shift 2
  if "$@" > /tmp/out 2>&1; then
    got=yes
  elif grep -qiE 'permission denied|not permitted' /tmp/out; then
    got=refused
  fi
  if [ "$got" = "$expected" ]; then
    printf '  ok      %-54s %s\n' "$what" "$got"
  else
    printf '  FAILED  %-54s %s, expected %s\n' "$what" "$got" "$expected"
    sed 's/^/          /' /tmp/out
    failed=1
  fi
}

# Creating a store takes an owner at a terminal; `script` provides one.
owner VAULTLY_HUMAN_MODE=1 script -qec "vaultly init" /dev/null > /tmp/init < /dev/null || cat /tmp/init
call vault_add "{\"vaultName\":\"app\",\"key\":\"API_KEY\",\"value\":\"$marker\"}" |
  owner vaultly mcp > /tmp/seed 2> /dev/null
grep -q '"stored":true' /tmp/seed

owner vaultly broker serve --socket "$socket" --agent "claude-code=$(id -u agent)" 2> /tmp/broker.log &
for _ in $(seq 100); do [ -S "$socket" ] && break; sleep 0.1; done
broker=$(pgrep -u vaultly -x vaultly)

echo "Agent and store belong to different users (broker):"
check "agent lists the store's files" refused as agent ls "$store"
check "agent reads a vault file" refused as agent cat "$store/vaults/app.vault"
check "agent changes the policy" refused as agent sh -c "echo '{}' > $store/agent-policy.json"
check "agent reads the broker's environment" refused as agent cat "/proc/$broker/environ"
check "agent reads the broker's memory" refused as agent head -c 1 "/proc/$broker/mem"
check "agent stops the broker" refused as agent kill "$broker"
check "agent replaces the socket" refused as agent rm -f "$socket"
call vault_keys '{"vaultName":"app"}' > /tmp/request
check "agent lists credential names through the broker" yes \
  sh -c "runuser -u agent -- vaultly broker connect --socket $socket < /tmp/request | tee /tmp/names | grep -q API_KEY"
check "the answer holds the credential's value" no grep -q "$marker" /tmp/names
check "another user gets an answer" no \
  sh -c "runuser -u stranger -- vaultly broker connect --socket $socket < /tmp/request | grep -q result"

echo "Agent and store belong to the same user (the default today):"
cp -r "$store" /home/agent/.vaultly && chown -R agent: /home/agent/.vaultly
check "agent lists the store's files" yes as agent ls /home/agent/.vaultly
check "agent reads a vault file (encrypted)" yes as agent sh -c 'cat $HOME/.vaultly/vaults/*'
exit "$failed"
CONTAINER
