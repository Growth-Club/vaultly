# Vaultly Platform

Private platform services for Vaultly (team control plane).

## Self-hosted

```bash
cp .env.example .env
docker compose up -d
```

The platform exposes:
- `GET /health` — health check
- `GET /v1/me` — current user/plan

Connect the CLI:

```bash
vaultly platform login --url http://localhost:8080 --token <token>
vaultly platform status
```

## Development

```bash
cargo run
# -> http://localhost:8080/health
```

## Continuous integration

GitHub Actions runs Rust formatting, Clippy, tests, a locked build, and local HTTP smoke checks on pushes and pull requests to `main`, or by manual dispatch. CI uses this repository’s dedicated Linux NUC runner on data2, with labels `self-hosted`, `Linux`, `X64`, `nuc`, `data2`, and `repo-growth-club-vaultly-platform`. The public Vaultly CLI repository has separate workflows.
