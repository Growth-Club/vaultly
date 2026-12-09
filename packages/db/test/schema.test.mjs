import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

const migrationsDir = new URL("../migrations/", import.meta.url);
const migrations = readdirSync(migrationsDir)
  .filter((file) => file.endsWith(".sql"))
  .sort()
  .map((file) => readFileSync(new URL(file, migrationsDir), "utf8"));

const db = new DatabaseSync(":memory:");
db.exec("PRAGMA foreign_keys = ON");
for (const migration of migrations) {
  for (const statement of migration.split("--> statement-breakpoint")) {
    const sql = statement.trim();
    if (sql) db.exec(sql);
  }
}

const run = (sql, ...params) => db.prepare(sql).run(...params);

run("INSERT INTO teams (id, name) VALUES (?, ?)", "team-1", "Self-hosted");
const team = db.prepare("SELECT id, name, created_at FROM teams WHERE id = ?").get("team-1");
assert.equal(team.name, "Self-hosted");
assert.equal(typeof team.created_at, "number");

run(
  "INSERT INTO accounts (id, team_id, email, role) VALUES (?, ?, ?, ?)",
  "account-1",
  "team-1",
  "owner@example.test",
  "owner",
);
assert.equal(
  db.prepare("SELECT role FROM accounts WHERE id = ?").get("account-1").role,
  "owner",
);

run(
  "INSERT INTO vaults (id, team_id, name) VALUES (?, ?, ?)",
  "vault-1",
  "team-1",
  "cf-production",
);
const vault = db.prepare("SELECT name, created_at, updated_at FROM vaults WHERE id = ?").get("vault-1");
assert.equal(vault.name, "cf-production");
assert.equal(typeof vault.created_at, "number");
assert.equal(typeof vault.updated_at, "number");

run("INSERT INTO vaults (id, team_id, name) VALUES (?, ?, ?)", "vault-2", "team-1", "cf-staging");
assert.throws(
  () => run("INSERT INTO vaults (id, team_id, name) VALUES (?, ?, ?)", "vault-3", "team-1", "cf-production"),
  /UNIQUE/,
);

run(
  "INSERT INTO audit_events (event_id, vault_id, ts, label) VALUES (?, ?, ?, ?)",
  1,
  "vault-1",
  1_767_225_600,
  "deploy",
);
assert.equal(db.prepare("SELECT COUNT(*) AS count FROM audit_events").get().count, 1);
assert.throws(
  () =>
    run(
      "INSERT INTO audit_events (event_id, vault_id, ts, label) VALUES (?, ?, ?, ?)",
      1,
      "vault-2",
      1_767_225_601,
      "duplicate",
    ),
  /UNIQUE/,
);

// Deleting a team cascades its vaults and accounts; indexed events lose the
// vault reference but remain queryable.
run("DELETE FROM teams WHERE id = ?", "team-1");
assert.equal(db.prepare("SELECT COUNT(*) AS count FROM accounts").get().count, 0);
assert.equal(db.prepare("SELECT COUNT(*) AS count FROM vaults").get().count, 0);
const event = db.prepare("SELECT vault_id, label FROM audit_events").get();
assert.equal(event.vault_id, null);
assert.equal(event.label, "deploy");

console.log("db schema ok");
