import { sql } from "drizzle-orm";
import { index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

/**
 * D1 holds only the metadata plane: team/account records, vault names, and an
 * index of audit events. Encrypted vault contents never leave the owner's
 * machine, and vault values never enter this database.
 */

const createdAt = integer("created_at", { mode: "timestamp" })
  .notNull()
  .default(sql`(unixepoch())`);

export const teams = sqliteTable("teams", {
  id: text("id").primaryKey(),
  name: text("name").notNull(),
  createdAt,
});

export const accounts = sqliteTable(
  "accounts",
  {
    id: text("id").primaryKey(),
    teamId: text("team_id")
      .notNull()
      .references(() => teams.id, { onDelete: "cascade" }),
    email: text("email").notNull(),
    role: text("role", { enum: ["owner", "admin", "member"] })
      .notNull()
      .default("member"),
    createdAt,
  },
  (table) => [uniqueIndex("accounts_team_email_unique").on(table.teamId, table.email)],
);

export const vaults = sqliteTable(
  "vaults",
  {
    id: text("id").primaryKey(),
    teamId: text("team_id")
      .notNull()
      .references(() => teams.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    createdAt,
    updatedAt: integer("updated_at", { mode: "timestamp" })
      .notNull()
      .default(sql`(unixepoch())`),
  },
  (table) => [
    uniqueIndex("vaults_team_name_unique").on(table.teamId, table.name),
    index("vaults_team_idx").on(table.teamId),
  ],
);

export const auditEvents = sqliteTable(
  "audit_events",
  {
    // Local row id in D1. `eventId` is the Durable Object's monotonic id.
    id: integer("id").primaryKey({ autoIncrement: true }),
    eventId: integer("event_id").notNull(),
    vaultId: text("vault_id").references(() => vaults.id, { onDelete: "set null" }),
    ts: integer("ts", { mode: "timestamp" }).notNull(),
    label: text("label").notNull(),
    createdAt,
  },
  (table) => [
    uniqueIndex("audit_events_event_id_unique").on(table.eventId),
    index("audit_events_ts_idx").on(table.ts),
    index("audit_events_vault_idx").on(table.vaultId),
  ],
);

export type Team = typeof teams.$inferSelect;
export type Account = typeof accounts.$inferSelect;
export type Vault = typeof vaults.$inferSelect;
export type AuditEvent = typeof auditEvents.$inferSelect;
