#!/bin/sh
# Run the built container image under the docker-compose hardening and check
# that it serves, reports healthy through its own HEALTHCHECK, runs as the
# unprivileged user and stops cleanly on SIGTERM.
# Usage: scripts/ci-image-smoke.sh [image]   (default vaultly-platform:ci)
set -eu
image=${1:-vaultly-platform:ci}
name=vaultly-platform-smoke-$$
volume=$name-data
viewer=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() {
  echo "image smoke: $*" >&2
  docker logs "$name" >&2 2>&1 || true
  exit 1
}

# No PLATFORM_BIND here: the image default must make the published port work.
docker run -d --name "$name" \
  --read-only --tmpfs /tmp:size=16m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --health-interval 1s --health-start-period 5s \
  -v "$volume:/data" -p 127.0.0.1::8080 \
  -e PLATFORM_TOKEN="$viewer" \
  "$image" >/dev/null
port=$(docker port "$name" 8080/tcp | head -n1 | sed 's/.*://')
base=http://127.0.0.1:$port

status=starting
for _ in $(seq 1 30); do
  status=$(docker inspect -f '{{.State.Health.Status}}' "$name")
  [ "$status" = healthy ] && break
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || fail "container exited"
  sleep 1
done
[ "$status" = healthy ] || fail "container health is $status, expected healthy"

uid=$(docker exec "$name" id -u)
[ "$uid" = 10001 ] || fail "container runs as uid $uid, expected 10001"

curl -fsS "$base/health" | grep -q '"status":"ok"' || fail "/health did not report ok"
curl -fsS -H "Authorization: Bearer $viewer" "$base/v1/me" | grep -q '"role":"viewer"' \
  || fail "/v1/me did not return the viewer role"
code=$(curl -s -o /dev/null -w '%{http_code}' "$base/v1/me")
[ "$code" = 401 ] || fail "anonymous /v1/me returned $code, expected 401"

# SIGTERM must drain and exit promptly instead of waiting for SIGKILL.
docker stop -t 10 "$name" >/dev/null
exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$name")
[ "$exit_code" = 0 ] || fail "container exited with $exit_code after SIGTERM, expected 0"

echo "Container image serves, is healthy as uid 10001 and stops cleanly on SIGTERM"
