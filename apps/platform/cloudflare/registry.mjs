// D1 metadata plane. Values never enter this module: rows hold team/account
// metadata, vault names, and an index of the Durable Object audit log.
const DEFAULT_TEAM_ID = "self-hosted";
const DEFAULT_TEAM_NAME = "Self-hosted";
const VAULT_COLUMNS =
  "id, team_id AS teamId, name, created_at AS createdAt, updated_at AS updatedAt";

export async function ensureDefaultTeam(db) {
  await db
    .prepare("INSERT INTO teams (id, name) VALUES (?, ?) ON CONFLICT(id) DO NOTHING")
    .bind(DEFAULT_TEAM_ID, DEFAULT_TEAM_NAME)
    .run();
}

export async function listVaults(db) {
  const { results } = await db
    .prepare(`SELECT ${VAULT_COLUMNS} FROM vaults ORDER BY name`)
    .all();
  return results;
}

export async function upsertVault(db, name) {
  await ensureDefaultTeam(db);
  await db
    .prepare(
      `INSERT INTO vaults (id, team_id, name, created_at, updated_at)
       VALUES (?, ?, ?, unixepoch(), unixepoch())
       ON CONFLICT(team_id, name) DO UPDATE SET updated_at = unixepoch()`,
    )
    .bind(crypto.randomUUID(), DEFAULT_TEAM_ID, name)
    .run();
  return db
    .prepare(`SELECT ${VAULT_COLUMNS} FROM vaults WHERE team_id = ? AND name = ?`)
    .bind(DEFAULT_TEAM_ID, name)
    .first();
}

// One statement however many events there are: D1 limits the queries of a request.
export async function indexAuditEvents(db, events) {
  await db
    .prepare(
      `INSERT INTO audit_events (event_id, ts, label)
       SELECT value ->> 'id', value ->> 'ts', value ->> 'label' FROM json_each(?) WHERE true
       ON CONFLICT(event_id) DO NOTHING`,
    )
    .bind(JSON.stringify(events))
    .run();
}
