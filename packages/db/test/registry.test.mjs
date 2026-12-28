import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateSQLiteDrizzleJson } from "drizzle-kit/api";
import tables from "../schema.cjs";

function metadata(name) {
  return JSON.parse(readFileSync(new URL("../migrations/meta/" + name, import.meta.url), "utf8"));
}

const last = metadata("_journal.json").entries.at(-1);
const expected = metadata(String(last.idx).padStart(4, "0") + "_snapshot.json");
// Compare stored definitions. Each Drizzle export creates its own snapshot ID.
const generated = JSON.parse(JSON.stringify(await generateSQLiteDrizzleJson(tables)));
for (const part of ["version", "dialect", "tables", "views", "enums"]) {
  assert.deepEqual(generated[part], expected[part], "Blood registry differs from migration " + last.tag + " in " + part);
}
console.log("Blood registry matches the migration snapshot for " + last.tag);
