import Database from "better-sqlite3";

const db = new Database("app.db");
const table = process.argv[2];
db.exec(`CREATE TABLE IF NOT EXISTS ${table} (id INTEGER)`);
const match = /a(b)/.exec(table);

function exec(query) {
  return query;
}

console.log(match, exec(`select ${table}`));
