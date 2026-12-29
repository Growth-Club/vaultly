// Drizzle Kit needs JavaScript table objects. The typed Blood registry
// supplies the columns, defaults, references and indexes in declaration order.
const { execFileSync } = require("node:child_process");
const { sql } = require("drizzle-orm");
const { check, index, integer, sqliteTable, text, uniqueIndex } = require("drizzle-orm/sqlite-core");

const schema = JSON.parse(execFileSync("blood", ["run", "drizzle.main", "--frozen"], {
  cwd: __dirname, encoding: "utf8",
}));
const tables = Object.create(null);
for (const table of schema) {
  const columns = Object.create(null);
  for (const field of table.columns) {
    const build = { text, integer }[field.kind];
    if (!build) throw new Error("Unsupported column type " + field.kind);
    let column = build(field.name);
    if (field.primary) column = column.primaryKey({ autoIncrement: field.autoIncrement });
    if (!field.nullable) column = column.notNull();
    if (field.defaultSql) column = column.default(sql.raw(field.defaultSql));
    if (field.reference) {
      const { table, column: target, onDelete, onUpdate } = field.reference;
      column = column.references(() => tables[table][target], { onDelete, onUpdate });
    }
    columns[field.name] = column;
  }
  tables[table.name] = sqliteTable(table.name, columns, (fields) => [
    ...table.indices.map((item) =>
      (item.unique ? uniqueIndex : index)(item.name).on(...item.columns.map((name) => fields[name]))),
    ...(table.checks ?? []).map((item) => check(item.name, sql.raw(item.sql))),
  ]);
}
module.exports = tables;
