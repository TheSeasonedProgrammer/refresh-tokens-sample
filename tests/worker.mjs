// One "tab" (a worker thread with the Web Locks API) or one process (the SQLite lock): fetches /orders once.
import { isMainThread, parentPort, workerData } from "node:worker_threads";
import { createTokenClient } from "../examples/token-client.mjs";
import { sqliteStore } from "../examples/sqlite-store.mjs";
import { withWebLock } from "../examples/web-lock.mjs";
const { origin, db, lock, crash } = isMainThread ? JSON.parse(process.argv[2]) : workerData;
let store = sqliteStore(db);
if (lock === "web") store = withWebLock(store);
if (lock === "none") store = { ...store, lock: (fn) => fn() };
if (crash) await store.lock(() => { process.kill(process.pid, "SIGKILL"); return new Promise(() => {}); });
const c = createTokenClient({ tokenUrl: `${origin}/token`, revokeUrl: `${origin}/revoke`, apiOrigin: origin, client: { client_id: "orders-app" }, store });
const alive = setInterval(() => {}, 1000); // in Node.js, waiting for a Web Lock doesn't keep a thread running; a tab stays open
let out;
try { out = String((await c.apiFetch("/orders")).status); } catch (e) { out = e.constructor.name; }
clearInterval(alive);
if (isMainThread) console.log(out); else parentPort.postMessage(out);
