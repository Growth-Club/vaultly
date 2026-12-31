#!/usr/bin/env bash
# What an agent can reach with the experimental broker, checked with three real
# OS users in a throwaway container. The host's users, stores and keyring are
# not involved, and the container has no network.
#
#   scripts/isolation-check.sh <linux vaultly binary> [image] [fake provider]
#
# The image needs the C library the binary was built for (default ubuntu:24.04).
# With the fake provider, it also deploys a site through the broker. That takes
# a test build of the Rust reference, which has the hooks this part needs. In
# the `harness` directory that scripts/blood/reference.sh writes:
#
#   cargo +stable build -p vaultly --features test-hooks
#   cargo +stable build -p vaultly-core --example fake_provider
#   REPO/apps/cli/scripts/isolation-check.sh target/debug/vaultly ubuntu:24.04 \
#     target/debug/examples/fake_provider
set -euo pipefail

binary=$(realpath -- "${1:?usage: isolation-check.sh <linux vaultly binary> [image] [fake provider]}")
image=${2:-ubuntu:24.04}
provider=()
if [ -n "${3:-}" ]; then
  provider=(--mount "type=bind,src=$(realpath -- "$3"),dst=/usr/local/bin/fake-provider,readonly")
fi

exec docker run --rm -i --network none \
  --mount "type=bind,src=$binary,dst=/usr/local/bin/vaultly,readonly" \
  "${provider[@]}" \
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

# A site of the agent. Its build writes down who it runs as and what it can
# read of the store.
testing=()
if command -v fake-provider > /dev/null; then
  stdbuf -oL fake-provider > /tmp/provider.log &
  for _ in $(seq 100); do [ -s /tmp/provider.log ] && break; sleep 0.1; done
  testing=(VAULTLY_TEST_PROVIDER="$(head -n 1 /tmp/provider.log)")
  account=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  as agent mkdir -p /home/agent/site/.git
  as agent tee /home/agent/site/build.sh > /dev/null <<BUILD
mkdir -p dist
id -un > dist/index.html
cat $store/vaults/app.vault >> dist/index.html 2>&1 || true
BUILD
  for entry in "CLOUDFLARE_API_TOKEN container-cloudflare-token" "CLOUDFLARE_ACCOUNT_ID $account"; do
    call vault_add "{\"vaultName\":\"app\",\"key\":\"${entry% *}\",\"value\":\"${entry#* }\"}" |
      owner vaultly mcp > /tmp/seed 2> /dev/null
    grep -q '"stored":true' /tmp/seed
  done
  chmod 755 /home/agent
  as_human() { owner VAULTLY_HUMAN_MODE=1 VAULTLY_ALLOW_NON_TTY_HUMAN=1 "${testing[@]}" vaultly "$@" > /dev/null; }
  as_human target add site --provider pages --vault app --account-id "$account" \
    --project site --project-dir /home/agent/site --build-command "sh build.sh"
  as_human policy grant claude-code --op deploy --vault app
  # From here on, the store's user cannot open the agent's files either.
  chmod 700 /home/agent
fi

owner "${testing[@]}" vaultly broker serve --socket "$socket" --agent "claude-code=$(id -u agent)" 2> /tmp/broker.log &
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

if [ ${#testing[@]} -gt 0 ]; then
  echo "A deployment through the broker, to a simulated provider:"
  in_site() { (cd /home/agent/site && as agent vaultly broker connect --socket "$socket" < "$1"); }
  check "the store's user opens the agent's repository" refused as vaultly ls /home/agent/site
  call deploy_target '{"targetId":"site"}' > /tmp/request
  in_site /tmp/request > /tmp/deployed || true
  check "agent deploys its site" yes grep -q '"state":"succeeded"' /tmp/deployed
  sleep 0.2
  check "the build ran as the agent's user" yes grep -qx 'received: agent' /tmp/provider.log
  check "the build reads a vault file" refused \
    sh -c '! grep -i "permission denied" /tmp/provider.log'
  check "the build is gone from the store afterwards" no \
    sh -c "ls -A $store/broker-builds | grep ."
  # A link in the output, to a file that only the store's user may read.
  as agent sh -c "echo 'ln -sf $store/audit.log dist/log.txt' >> /home/agent/site/build.sh"
  in_site /tmp/request > /tmp/linked || true
  check "agent publishes a file of the store through a link" no \
    sh -c "! grep -q 'unsupported symlink' /tmp/linked"
  call deploy_target_exec '{"targetId":"site","script":"smoke"}' > /tmp/request
  in_site /tmp/request > /tmp/script || true
  check "agent runs a maintenance script" no sh -c '! grep -q "does not offer it" /tmp/script'
  check "the provider got one deployment" yes \
    sh -c '[ "$(grep -c "^POST .*/deployments$" /tmp/provider.log)" = 1 ]'
fi

echo "Agent and store belong to the same user (the default today):"
cp -r "$store" /home/agent/.vaultly && chown -R agent: /home/agent/.vaultly
check "agent lists the store's files" yes as agent ls /home/agent/.vaultly
check "agent reads a vault file (encrypted)" yes as agent sh -c 'cat $HOME/.vaultly/vaults/*'
exit "$failed"
CONTAINER
