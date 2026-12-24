# Stores of earlier releases

`store-1.2.4` was written by the released 1.2.4 program in a container without a
network. `tests/upgrade.rs` opens a copy of it with the current code. The password is
`container-only-password`, and every value is made up:

| Vault | Credential | Value |
|---|---|---|
| `demo` | `DEPLOY_TOKEN` | `old-value-2`, before that `old-value-1` |
| `demo` | `SHORT_LIVED` | `old-value-3`, expired on 20 December 2026 |
| `demo` | `REMOVED` | `old-value-4`, in the trash |
| `cf-old` | `CLOUDFLARE_ACCOUNT_ID` | A made-up number |

A new release that changes a file format gets its own store next to this one. Make it
in a throwaway container where `vaultly` is that release:

```bash
export HOME=/out/home VAULTLY_DIR=/out/store VAULTLY_MASTER_PASSWORD=container-only-password
mkdir -p "$HOME"
printf '%s\n' container-only-password container-only-password n n |
  VAULTLY_HUMAN_MODE=1 script -qec "vaultly init" /dev/null
call() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"%s","arguments":%s}}\n' "$1" "$2"; }
{
  echo '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}'
  echo '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  call vault_add '{"vaultName":"demo","key":"DEPLOY_TOKEN","value":"old-value-1"}'
  call vault_add '{"vaultName":"demo","key":"DEPLOY_TOKEN","value":"old-value-2"}'
  call vault_add '{"vaultName":"demo","key":"SHORT_LIVED","value":"old-value-3","expiresAt":"2026-12-20T00:00:00Z"}'
  call vault_add '{"vaultName":"demo","key":"REMOVED","value":"old-value-4"}'
  call vault_delete '{"vaultName":"demo","key":"REMOVED"}'
  call vault_add '{"vaultName":"cf-old","key":"CLOUDFLARE_ACCOUNT_ID","value":"0123456789abcdef0123456789abcdef"}'
  sleep 3
} | vaultly mcp
```
