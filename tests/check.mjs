// Runs every example in examples/ against the small auth server and API in server.mjs. No packages: npm test
import { execFile } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import assert from "node:assert/strict";
import { startServer } from "./server.mjs";
import { createTokenClient, RefreshUnavailable, SignInRequired } from "../examples/token-client.mjs";
import { memoryStore } from "../examples/memory-store.mjs";
import { sqliteStore } from "../examples/sqlite-store.mjs";

const authorizeRequest = readFileSync(new URL("../examples/authorize-request.txt", import.meta.url), "utf8");
const workerFile = fileURLToPath(new URL("./worker.mjs", import.meta.url));
const usageFile = fileURLToPath(new URL("../examples/usage.mjs", import.meta.url));
process.chdir(mkdtempSync(join(tmpdir(), "refresh-tokens-"))); // the SQLite files go here, not in the repo

process.removeAllListeners("warning"); // node:sqlite prints an ExperimentalWarning on some Node 24 versions
let pass = 0;
const ok = (m) => { pass++; console.log("PASS", m); };
console.log(`      Node ${process.versions.node}`);

async function setup(opts = {}, clientOpts = {}) {
  const s = await startServer(opts);
  const store = memoryStore();
  const t = { offset: 0 };
  const c = createTokenClient({ ...s.urls, client: { client_id: "orders-app" }, store, now: () => Date.now() + s.offset + t.offset, ...clientOpts });
  await c.signIn(s.login());
  return { s, store, c, t };
}
const advance = (s, seconds) => { s.offset += seconds * 1000; };
const get = async (c, path = "/orders", init) => (await c.apiFetch(path, init)).status;

{ // the authorize request in the article
  const q = new URL("http://x" + authorizeRequest.replace(/\n\s*/g, "").match(/^GET (\S+) HTTP/)[1]).searchParams;
  assert.ok(q.get("scope").split(" ").includes("offline_access")); assert.equal(q.get("prompt"), "consent"); assert.equal(q.get("code_challenge").length, 43);
  ok("authorize request: offline_access, prompt=consent, PKCE");
}
{ // on time
  const { s, c, store } = await setup();
  advance(s, 539); assert.equal(await get(c), 200); assert.equal(s.refreshes, 0);
  const old = store.read().refreshToken;
  advance(s, 2); assert.equal(await get(c), 200); assert.equal(s.refreshes, 1);
  assert.notEqual(store.read().refreshToken, old); assert.ok(s.api.every((r) => r.status === 200));
  s.close(); ok("600 s token: no refresh at 539 s, one at 541 s, the API never answers 401");
}
{ // short lifetimes
  const { s, c } = await setup({ expiresIn: 30 });
  for (let i = 0; i < 20; i++) assert.equal(await get(c), 200);
  assert.equal(s.refreshes, 0); advance(s, 25); await get(c); assert.equal(s.refreshes, 1);
  s.close(); ok("30 s token: 20 calls make no refresh (a fixed 60 s margin would refresh on every call)");
}
for (const min of [10, -10]) { // wrong clock
  const { s, c, t, store } = await setup();
  store.clear(); t.offset = min * 60_000; await c.signIn(s.login());
  for (let i = 0; i < 5; i++) { assert.equal(await get(c), 200); advance(s, 100); }
  assert.equal(s.refreshes, 0); advance(s, 60); assert.equal(await get(c), 200); assert.equal(s.refreshes, 1);
  assert.ok(s.api.every((r) => r.status === 200));
  s.close(); ok(`device clock ${min} minutes off: still refreshes on time, no 401`);
}
{ // burst
  const { s, c } = await setup({ delay: 20 });
  advance(s, 700); const r = await Promise.all(Array.from({ length: 100 }, () => get(c)));
  assert.ok(r.every((x) => x === 200)); assert.equal(s.refreshes, 1);
  s.access.clear(); const r2 = await Promise.all(Array.from({ length: 100 }, () => get(c)));
  assert.ok(r2.every((x) => x === 200)); assert.equal(s.refreshes, 2);
  s.close(); ok("100 calls at once with an expired token: 1 refresh; 100 calls all answered 401: 1 refresh");
}
{ // server that doesn't rotate
  const { s, c, store } = await setup({ rotate: false });
  const rt = store.read().refreshToken;
  for (let i = 0; i < 3; i++) { advance(s, 700); assert.equal(await get(c), 200); }
  assert.equal(store.read().refreshToken, rt); s.close(); ok("no refresh_token in the response: the old one is kept, 3 refreshes work");
}
{ // 401 and 403
  const { s, c } = await setup();
  s.access.clear();
  assert.equal(await get(c, "/orders", { method: "POST", body: "qty=1" }), 200);
  assert.deepEqual(s.api.map((r) => [r.status, r.body]), [[401, "qty=1"], [200, "qty=1"]]);
  assert.equal(await get(c, "/admin"), 403); assert.equal(s.refreshes, 1);
  const stream = new Blob(["qty=1"]).stream(); s.access.clear();
  await assert.rejects(c.apiFetch("/orders", { method: "POST", body: stream, duplex: "half" }), TypeError);
  await assert.rejects(c.apiFetch("https://evil.example/x"), /won't send the token/);
  s.close(); ok("401: one refresh, one retry with the same body; 403: no refresh; a stream body can't be retried; other origins refused");
}
{ // API that always says 401
  const { s, c } = await setup();
  s.now = () => Infinity; assert.equal(await get(c), 401); assert.equal(s.refreshes, 1); assert.equal(s.api.length, 2);
  s.close(); ok("an API that keeps answering 401: 2 calls and 1 refresh, then the 401 is returned (no loop)");
}
{ // outage while the access token is still good
  const { s, c, store } = await setup();
  s.fail = Array(50).fill({ status: 503 });
  advance(s, 545); for (let i = 0; i < 10; i++) assert.equal(await get(c), 200);
  assert.equal(s.refreshes, 2);
  advance(s, 60); await assert.rejects(get(c), RefreshUnavailable); assert.ok(store.read());
  s.fail = []; advance(s, 10); assert.equal(await get(c), 200);
  s.close(); ok("503s: calls work until the access token expires, then RefreshUnavailable; the session survives and recovers");
}
{ // 429
  const { s, c } = await setup();
  s.fail = [{ status: 429, headers: { "Retry-After": "120" } }];
  advance(s, 700); await assert.rejects(get(c), RefreshUnavailable); advance(s, 110); await assert.rejects(get(c), RefreshUnavailable);
  assert.equal(s.refreshes, 1); advance(s, 11); assert.equal(await get(c), 200); assert.equal(s.refreshes, 2);
  s.close(); ok("429 with Retry-After: 120: no more requests for 120 s, then one that works");
}
{ // lost response
  const { s, c } = await setup({ leeway: 30 });
  s.fail = [{ lost: true }]; advance(s, 700); assert.equal(await get(c), 200); assert.equal(s.refreshes, 2);
  const gap = s.refreshTimes[1] - s.refreshTimes[0]; assert.ok(gap < 1500, `${gap}`);
  s.close();
  const b = await setup({ leeway: 30 }); // both attempts lost, next try after the window
  b.s.fail = [{ lost: true }, { lost: true }]; advance(b.s, 700); await assert.rejects(get(b.c), RefreshUnavailable);
  advance(b.s, 60); await assert.rejects(get(b.c), SignInRequired); b.s.close();
  const d = await setup({ leeway: 0 });
  d.s.fail = [{ lost: true }]; advance(d.s, 700); await assert.rejects(get(d.c), SignInRequired); assert.equal(d.store.read(), null); d.s.close();
  ok(`lost response: retried after ${gap} ms; saved by a 30 s window, not after it, and not on a server without one`);
}
{ // timeout
  const { s, c } = await setup({ leeway: 30, delay: 400 }, { timeoutMs: 200 });
  advance(s, 700); setTimeout(() => (s.delay = 0), 220); assert.equal(await get(c), 200); assert.equal(s.refreshes, 2);
  s.close(); ok("a refresh that hangs is abandoned at the timeout and retried");
}
{ // final and configuration errors
  const { s, c, store } = await setup();
  s.sessions[0].revoked = true; advance(s, 700);
  await assert.rejects(get(c), SignInRequired); await assert.rejects(get(c), SignInRequired);
  assert.equal(s.refreshes, 1); assert.equal(store.read(), null); s.close();
  const b = await setup({}, { client: { client_id: "typo" } });
  advance(b.s, 700); await assert.rejects(get(b.c), /401 invalid_client/); assert.ok(b.store.read()); b.s.close();
  ok("invalid_grant: session cleared after 1 request; invalid_client: reported, session kept");
}
{ // sign out
  const { s, c, store } = await setup({ delay: 50 });
  advance(s, 700); const inFlight = get(c); await new Promise((r) => setTimeout(r, 10));
  assert.equal(await c.signOut(), true); await inFlight.catch(() => {});
  assert.equal(store.read(), null); assert.equal(s.sessions[0].revoked, true); await assert.rejects(get(c), SignInRequired); s.close();
  const b = await setup({ revokeStatus: 503 }); assert.equal(await b.c.signOut(), false); assert.equal(b.store.read(), null); b.s.close();
  ok("sign-out during a refresh: stays signed out, the newest token is revoked; a 503 from /revoke returns false");
}
// ---- several tabs or processes sharing one session
const proc = (data) => new Promise((r) => execFile(process.execPath, ["--no-warnings", workerFile, JSON.stringify(data)], (e, out) => r(out.trim() || "killed")));
const tab = (data) => new Promise((r, j) => new Worker(workerFile, { workerData: data }).once("message", r).once("error", j).once("exit", () => r("exited")));
const wipe = (db) => { for (const x of ["", "-journal"]) rmSync(db + x, { force: true }); };
async function shared(name, start, n, lock) {
  const db = `${name}.db`; wipe(db);
  const s = await startServer({ delay: 1500 });
  const c = createTokenClient({ ...s.urls, client: { client_id: "orders-app" }, store: sqliteStore(db) });
  await c.signIn(s.login(), Date.now() - 700_000); s.access.clear();
  const r = await Promise.all(Array.from({ length: n }, () => start({ origin: s.origin, db, lock })));
  const out = { ok: r.filter((x) => x === "200").length, refreshes: s.refreshes, revoked: s.sessions[0].revoked };
  s.close(); return out;
}
const [tabs, procs, none] = await Promise.all([shared("tabs", tab, 8, "web"), shared("procs", proc, 8, "sqlite"), shared("none", proc, 8, "none")]);
assert.deepEqual(tabs, { ok: 8, refreshes: 1, revoked: false }); ok("8 tabs (worker threads, Web Locks): 8 answers, 1 refresh");
assert.deepEqual(procs, { ok: 8, refreshes: 1, revoked: false }); ok("8 processes (SQLite lock): 8 answers, 1 refresh");
assert.equal(none.revoked, true); assert.ok(none.refreshes > 1);
ok(`8 processes without the lock: ${none.refreshes} refreshes, session revoked`);
{ // a process killed while holding the lock
  const db = "crash.db"; wipe(db);
  const s = await startServer();
  await createTokenClient({ ...s.urls, client: { client_id: "orders-app" }, store: sqliteStore(db) }).signIn(s.login(), Date.now() - 700_000);
  assert.equal(await proc({ origin: s.origin, db, crash: true }), "killed");
  const t = Date.now(); assert.equal(await proc({ origin: s.origin, db }), "200"); assert.ok(Date.now() - t < 5000);
  if (process.platform !== "win32") assert.equal(statSync(db).mode & 0o777, 0o600);
  // usage.mjs, as shown
  wipe("session.db"); const env = { ...process.env, TOKEN_URL: s.urls.tokenUrl, REVOKE_URL: s.urls.revokeUrl, API_ORIGIN: s.origin };
  const runUsage = () => new Promise((r) => execFile(process.execPath, ["--no-warnings", usageFile], { env }, (e, out) => r(out.trim())));
  assert.equal(await runUsage(), "Please sign in again.");
  const store = sqliteStore("session.db");
  const c = createTokenClient({ ...s.urls, client: { client_id: "orders-app" }, store });
  await c.signIn(s.login()); assert.equal(await runUsage(), '200 {"orders":3}');
  await c.signIn(s.login(), Date.now() - 700_000); s.fail = [{ status: 503 }, { status: 503 }];
  assert.match(await runUsage(), /still signed in/); assert.equal(await runUsage(), '200 {"orders":3}');
  s.close(); ok("a process killed while holding the lock blocks nobody; the file is 0600; usage.mjs prints all three outcomes");
}
console.log(`\n${pass} checks passed`);
process.exit(0);
