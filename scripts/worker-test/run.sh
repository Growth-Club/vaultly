#!/bin/sh
set -eu
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
workerd test --experimental -d "test-data=$test_dir" scripts/worker-test/config.capnp
