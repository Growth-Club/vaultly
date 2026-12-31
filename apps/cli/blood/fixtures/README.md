# Historical store fixtures

Both directories contain made-up test data copied from the pinned
[pre-port Git revision](../../../../scripts/blood/reference.py).

- `store-1.2.4` was created by the released 1.2.4 program in a disconnected
  container. The [lifecycle benchmark](../src/bench_lifecycle.blood)
  migrates a private copy and checks the live, expired and removed entries.
- `store-v4-rustcrypto-0.10` preserves the earlier format-4 encoding for
  compatibility tests.

[Source verification](../../../../scripts/blood/check_sources.py) compares
every file with the Git archive. The [interoperability test](../historical_parity.py)
checks both stores with both implementations using private copies. The original
creation notes are in the exported reference tree at
`apps/cli/rust/crates/vaultly-core/tests/fixtures/README.md`.
