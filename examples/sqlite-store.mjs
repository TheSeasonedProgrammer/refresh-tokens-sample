// sqlite-store.mjs: for command-line tools and workers that share one sign-in. SQLite (built into Node.js) gives
// two things a plain file doesn't: writes that happen completely or not at all, and a lock that a crash releases.
import { chmodSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

export function sqliteStore(path) {
  const db = new DatabaseSync(path, { timeout: 30_000 }); // how long to wait for another process's lock
  chmodSync(path, 0o600); // only this user can read it (on Windows, folder permissions decide)
  db.exec("CREATE TABLE IF NOT EXISTS session (id INTEGER PRIMARY KEY CHECK (id = 1), tokens TEXT NOT NULL)");
  return {
    read() {
      const row = db.prepare("SELECT tokens FROM session").get();
      return row ? JSON.parse(row.tokens) : null;
    },
    write(tokens) {
      db.prepare("INSERT OR REPLACE INTO session VALUES (1, ?)").run(JSON.stringify(tokens));
    },
    clear() {
      db.exec("DELETE FROM session");
    },
    async lock(fn) {
      db.exec("BEGIN IMMEDIATE"); // one process at a time gets past this line
      try {
        return await fn();
      } finally {
        db.exec("COMMIT"); // also when fn throws: signing out after invalid_grant has to be saved
      }
    },
  };
}
