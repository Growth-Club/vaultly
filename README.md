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