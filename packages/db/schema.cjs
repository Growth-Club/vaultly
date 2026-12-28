// Drizzle's migration generator consumes JavaScript table objects. Reflect the
// schema emitted by Blood in a fresh in-memory SQLite database so there is only
// one definition of each table, column, foreign key and index.
const { execFileSync } = require("node:child_process");
const { DatabaseSync } = require("node:sqlite");
const { sql } = require("drizzle-orm");
const { index, integer, sqliteTable, text, uniqueIndex } = require("drizzle-orm/sqlite-core");

const db = new DatabaseSync(":memory:");
const tables = Object.create(null);
const rows = (query, ...args) => db.prepare(query).all(...args);

try {
  db.exec(execFileSync("blood", ["run", "migration.main", "--frozen"], { cwd: __dirname, encoding: "utf8" }));
  for (const table of rows("SELECT name, sql FROM sqlite_schema WHERE type = 'table' AND name NOT GLOB 'sqlite_*' ORDER BY name")) {
    if (/\b(?:CHECK|GENERATED|COLLATE|WITHOUT ROWID|STRICT)\b/i.test(table.sql)) {
      throw new Error("Unsupported registry constraint in " + table.name);
    }
    const columns = Object.create(null);
    const keys = rows("SELECT * FROM pragma_foreign_key_list(?)", table.name);
    for (const field of rows("SELECT * FROM pragma_table_info(?) ORDER BY cid", table.name)) {
      const build = { TEXT: text, INTEGER: integer }[field.type];
      if (!build || field.pk > 1) throw new Error("Unsupported registry column " + field.name);
      let column = build(field.name);
      if (field.pk) column = column.primaryKey({ autoIncrement: /\bAUTOINCREMENT\b/i.test(table.sql) });
      if (field.notnull) column = column.notNull();
      if (field.dflt_value !== null) {
        const value = field.dflt_value;
        // SQLite strips the outer parentheses from expression defaults.
        column = column.default(sql.raw(value.endsWith(")") ? "(" + value + ")" : value));
      }
      for (const key of keys.filter((key) => key.from === field.name)) {
        if (key.seq !== 0) throw new Error("Unsupported composite foreign key");
        column = column.references(() => tables[key.table][key.to], {
          onDelete: key.on_delete.toLowerCase(), onUpdate: key.on_update.toLowerCase(),
        });
      }
      columns[field.name] = column;
    }
    const indexes = rows("SELECT * FROM pragma_index_list(?) WHERE origin != 'pk'", table.name).map((item) => {
      const parts = rows("SELECT name FROM pragma_index_info(?) ORDER BY seqno", item.name);
      if (item.origin !== "c" || item.partial || parts.some((part) => !part.name)) {
        throw new Error("Unsupported registry index " + item.name);
      }
      return { build: item.unique ? uniqueIndex : index, name: item.name, parts };
    });
    tables[table.name] = sqliteTable(table.name, columns, (t) =>
      indexes.map(({ build, name, parts }) => build(name).on(...parts.map((part) => t[part.name]))));
  }
} finally {
  db.close();
}
module.exports = tables;
