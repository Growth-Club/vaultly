# Replace, back up and recover

Commands here are owner commands: put `VAULTLY_HUMAN_MODE=1` in front, in your
own terminal.

## Replace a credential

Vaultly stores a copy of a credential. The provider that issued it does not
know Vaultly, so changing the copy does not change the credential. Which steps
you need depends on who made the value:

| The value | Steps |
|---|---|
| A provider issued it: an API token, an OAuth secret, a database password | 1. Create a new one at the provider. 2. `vaultly add <VAULT> <KEY>` and type it. 3. Copy it again wherever `vaultly sync status` says *out of date*. 4. Check that it works, for example with `vaultly cf zones <VAULT>`. 5. Revoke the old one at the provider |
| A password of a Neon database | `vaultly rotate <VAULT> <KEY> --at-provider neon:<PROJECT>/<BRANCH>/<ROLE>` does steps 1, 2 and 5. Then step 3 ([details](cli-reference.md#rotation-at-neon)) |
| Your own software made it up: a session key, a webhook secret | 1. `vaultly rotate <VAULT> <KEY>`. 2. Copy it again wherever it is used. 3. Restart what reads it |

Without `--at-provider`, `vaultly rotate` says every time that only Vaultly's
copy changed. It refuses the provider credentials that Vaultly itself uses, because a random
value cannot work there. For any other provider's token it cannot know: use
`add`.

A replaced value stays in the history:

```bash
vaultly history my-app API_TOKEN               # dates only
vaultly rollback my-app API_TOKEN --version 0  # the most recent earlier version
```

Vaultly keeps 100 versions of each credential and 2,000 in each vault. A
rollback brings back Vaultly's copy. If the provider has revoked that value, it
stays revoked.

## Expiry dates

```bash
vaultly add my-app API_TOKEN --expires 2027-03-01T00:00:00Z   # or --ttl <seconds>
vaultly health
```

Give a credential the expiry date its provider shows. Vaultly does not ask the
provider. `health`, `expire`, `status`, `vault_status` and `project check` all
call it *expiring soon* within 14 days. An expired credential is refused where
Vaultly uses it itself.

## Undo a deletion

```bash
vaultly trash list
vaultly trash restore my-app API_TOKEN   # one credential
vaultly trash restore my-app             # a vault removed with `vaultly delete my-app`
```

The trash holds 500 credentials for each vault. A restored vault has its
current values and not its earlier versions. Do not move files in `~/.vaultly`
by hand: Vaultly treats a file that reappears as tampering.

## Back up

```bash
vaultly backup ~/vaultly-2026-12.json
vaultly backup --check ~/vaultly-2026-12.json
```

`--check` opens every vault in the file with the backup's master password,
compares it with the backup's own seal and changes nothing. It also names vaults
of your store that the backup lacks. Keep the file somewhere other than this
machine. It is encrypted, but anyone who has it can try passwords against it
for as long as they like.

| In a backup | Not in a backup |
|---|---|
| Every vault: values, names, expiry dates, labels | Agent permissions, approvals and program pins |
| The settings needed to open it with its master password | Deployment targets |
| | Earlier versions, trash and the audit log |
| | The connection to a Platform |

Permissions are left out on purpose: restoring an old backup must not bring back
a permission you have since taken away.

## Restore

On a new machine, install Vaultly and restore straight away. Do not run `init`
first: it would create a store with a different key.

```bash
vaultly restore ~/vaultly-2026-12.json
```

It asks for the master password the backup was made with, and checks it before
it writes anything. That password is now the password of the new store. Then
store it for your agents (`vaultly keychain store`), grant permissions
(`vaultly policy grant`) and register your targets (`vaultly target adopt`).
A store made this way has no policy file, so agents may also delete
credentials (to the trash). To take that away, as in a store made by `init`:

```bash
vaultly policy revoke '*' --op delete
```

In a store you already use, `restore` replaces vaults of the same name and keeps
the others. `--replace` also removes the vaults that the backup lacks. When the
backup comes from another store, or from before a password change, add
`--reencrypt`; Vaultly then asks for both passwords.

An interrupted restore is finished or undone the next time you unlock.

## Change the master password

```bash
vaultly passwd
vaultly keychain store
```

This encrypts every vault, the history and the trash again. Running servers
stop with `stale_key`; restart them. Backups and copies of deleted vaults keep
the old password, so delete them if that password has leaked. If a value may
have leaked, change it at its provider: a new master password does not help.

There is no way back into a store without its master password, for you or for
anyone else. If you have forgotten it, `vaultly init` starts over: it asks you
to type the store's directory, deletes every vault and creates an empty store.
With a backup whose password you know, `vaultly restore <FILE> --reencrypt` then
brings its vaults back. Without one, create new credentials at the providers.

## Stop everything

```bash
vaultly kill     # every process locks, the stored password is removed
vaultly unlock   # when it is safe again
vaultly keychain store
```

`kill` asks for a `y` and no password. What an agent did until then is in
`vaultly receipts` and `vaultly audit`.

## Something is wrong with a file

| You see | Do this |
|---|---|
| `integrity_violation`, or a warning at unlock | `vaultly integrity` lists the files. If you restored or moved files yourself, `vaultly integrity --accept --confirm ACCEPT` accepts them as they are. If you did not, restore a backup into a new directory and compare |
| `vault_corrupt` | Restore that vault from a backup |
| `store_busy` | Another Vaultly process is writing. Try again |
| `recovery_pending` | Read the message: a restore or password change was interrupted and could not be settled |

## Upgrade

The first unlock with a new version may convert the store. Older versions
cannot read it afterwards, so take a backup first. Upgrade notes for each
release are in the [changelog](../CHANGELOG.md).
