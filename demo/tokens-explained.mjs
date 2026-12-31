// One sign-in, from the code exchange to signing out, with real tokens. Node.js only, no packages.
// Everything is in this file: the auth server, the API and the app. Each run makes new keys and tokens.
import { createServer } from "node:http";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from "node:crypto";
import assert from "node:assert/strict";

const b64 = (x) => Buffer.from(typeof x === "string" || Buffer.isBuffer(x) ? x : JSON.stringify(x)).toString("base64url");
const read = (part) => JSON.parse(Buffer.from(part, "base64url"));
const sha = (s) => createHash("sha256").update(s).digest();
let offset = 0; // move time without waiting
const now = () => Math.floor(Date.now() / 1000) + offset;

const ISS = "https://login.example.com", API = "https://api.example.com", CLIENT = "orders-app", KID = "key-2026-12";
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const ES = { dsaEncoding: "ieee-p1363" };
function jwt(typ, claims) {
  const input = `${b64({ alg: "ES256", typ, kid: KID })}.${b64(claims)}`;
  return `${input}.${sign("sha256", Buffer.from(input), { key: privateKey, ...ES }).toString("base64url")}`;
}

// ---- the auth server
const codes = new Map(), sessions = new Map(), refreshTokens = new Map(); // refresh tokens by hash
const alice = { sub: "user_8f3a", name: "Alice Moreno", email: "alice@example.com" };
function issue(session, first) {
  const iat = now();
  const access_token = jwt("at+jwt", { iss: ISS, sub: alice.sub, aud: API, client_id: CLIENT, scope: session.scope, iat, exp: iat + 600, jti: randomUUID(), sid: session.id });
  const refresh_token = randomBytes(32).toString("base64url");
  refreshTokens.set(sha(refresh_token).toString("hex"), { session: session.id, expires: iat + 14 * 86400, used: null });
  const out = { access_token, token_type: "Bearer", expires_in: 600, refresh_token, scope: session.scope };
  if (first) out.id_token = jwt("JWT", { iss: ISS, sub: alice.sub, aud: CLIENT, iat, exp: iat + 600, auth_time: session.authTime, nonce: session.nonce, name: alice.name, email: alice.email });
  return out;
}
function token(p) {
  const bad = { status: 400, body: { error: "invalid_grant" } };
  if (p.get("grant_type") === "authorization_code") {
    const c = codes.get(p.get("code")); codes.delete(p.get("code"));
    if (!c || sha(p.get("code_verifier") ?? "").toString("base64url") !== c.challenge) return bad;
    const session = { id: `sess_${randomBytes(4).toString("hex")}`, scope: c.scope, nonce: c.nonce, authTime: c.authTime, revoked: false };
    sessions.set(session.id, session);
    return { status: 200, body: issue(session, true) };
  }
  const row = refreshTokens.get(sha(p.get("refresh_token") ?? "").toString("hex"));
  const session = row && sessions.get(row.session);
  if (!row || session.revoked || row.expires <= now()) return bad;
  if (row.used) { session.revoked = true; return bad; } // used twice: someone has a copy
  row.used = now();
  return { status: 200, body: issue(session, false) };
}

// ---- the API: knows the public key, the issuer and its own name. No database, no call to the auth server.
function check(auth, scope) {
  const [h, p, s] = (auth ?? "").replace(/^Bearer /, "").split(".");
  const no = (status, why) => ({ status, body: { why } });
  if (!s) return no(401, "not a JWT");
  let head; try { head = read(h); } catch { return no(401, "not a JWT"); }
  if (head.alg !== "ES256" || !verify("sha256", Buffer.from(`${h}.${p}`), { key: publicKey, ...ES }, Buffer.from(s, "base64url"))) return no(401, "signature doesn't match");
  const c = read(p);
  if (head.typ !== "at+jwt") return no(401, "not an access token");
  if (c.iss !== ISS) return no(401, "wrong issuer");
  if (c.aud !== API) return no(401, "meant for someone else");
  if (c.exp <= now()) return no(401, "expired");
  if (!c.scope.split(" ").includes(scope)) return no(403, `needs ${scope}`);
  return { status: 200, body: { user: c.sub, orders: 3 } };
}

const server = createServer(async (req, res) => {
  let raw = ""; for await (const c of req) raw += c;
  let r;
  if (req.url === "/token") r = token(new URLSearchParams(raw));
  else if (req.url === "/revoke") { const row = refreshTokens.get(sha(new URLSearchParams(raw).get("token")).toString("hex")); if (row) sessions.get(row.session).revoked = true; r = { status: 200, body: {} }; }
  else r = check(req.headers.authorization, req.method === "DELETE" ? "orders:write" : "orders:read");
  res.writeHead(r.status, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(r.body));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const base = `http://127.0.0.1:${server.address().port}`;
const post = async (path, params) => { const r = await fetch(base + path, { method: "POST", body: new URLSearchParams(params) }); return { status: r.status, body: await r.json() }; };
const api = async (t, method = "GET") => { const r = await fetch(base + "/orders", { method, headers: { Authorization: `Bearer ${t}` } }); return { status: r.status, ...(await r.json()) }; };

let passed = 0;
const is = (name, r, status, why) => { assert.equal(r.status, status, name); if (why) assert.equal(r.why ?? r.body?.error, why, name); passed++; console.log("PASS", status, name, why ?? ""); };

/** Alice signs in at the auth server; the browser comes back with a code. */
function signIn() {
  const verifier = randomBytes(32).toString("base64url"), code = randomBytes(16).toString("base64url"), nonce = randomBytes(12).toString("base64url");
  codes.set(code, { challenge: sha(verifier).toString("base64url"), scope: "openid orders:read offline_access", nonce, authTime: now() - 4 });
  return { code, verifier };
}
const exchange = ({ code, verifier }) => post("/token", { grant_type: "authorization_code", client_id: CLIENT, code, code_verifier: verifier });
const refresh = (rt) => post("/token", { grant_type: "refresh_token", client_id: CLIENT, refresh_token: rt });

const login = signIn();
const first = await exchange(login); is("code exchange", first, 200);
is("the same code again", await exchange(login), 400, "invalid_grant");
is("code without the right verifier", await exchange({ ...signIn(), verifier: "wrong" }), 400, "invalid_grant");
const A = first.body;
const parts = A.access_token.split("."), idParts = A.id_token.split(".");
assert.deepEqual(Object.keys(read(parts[1])).length, 9);
assert.throws(() => read(A.refresh_token)); // nothing to decode
assert.equal(Buffer.from(parts[2], "base64url").length, 64);
const row = refreshTokens.get(sha(A.refresh_token).toString("hex"));
assert.ok(!JSON.stringify([...refreshTokens]).includes(A.refresh_token));

is("access token", await api(A.access_token), 200);
const edited = [parts[0], b64({ ...read(parts[1]), scope: "openid orders:read orders:write offline_access" }), parts[2]].join(".");
is("access token, scope edited", await api(edited, "DELETE"), 401, "signature doesn't match");
is("ID token sent to the API", await api(A.id_token), 401, "not an access token");
is("refresh token sent to the API", await api(A.refresh_token), 401, "not a JWT");
is("DELETE without orders:write", await api(A.access_token, "DELETE"), 403, "needs orders:write");
offset = 599; is("access token after 599 s", await api(A.access_token), 200);
offset = 601; is("access token after 601 s", await api(A.access_token), 401, "expired");
const second = await refresh(A.refresh_token); is("refresh", second, 200);
const B = second.body; assert.ok(!B.id_token); assert.notEqual(B.refresh_token, A.refresh_token);
is("new access token", await api(B.access_token), 200);
const c1 = read(parts[1]), c2 = read(B.access_token.split(".")[1]);
const changed = Object.keys(c1).filter((k) => c1[k] !== c2[k]); assert.deepEqual(changed, ["iat", "exp", "jti"]);
is("old refresh token again", await refresh(A.refresh_token), 400, "invalid_grant");
is("newest refresh token after that", await refresh(B.refresh_token), 400, "invalid_grant");
// a second sign-in, then sign out
const S = (await exchange(signIn())).body;
is("revoke", await post("/revoke", { token: S.refresh_token }), 200);
is("refresh after signing out", await refresh(S.refresh_token), 400, "invalid_grant");
is("access token after signing out", await api(S.access_token), 200);
offset += 601; is("the same access token 10 minutes later", await api(S.access_token), 401, "expired");

console.log("\nAccess token, for the API:", A.access_token, "\n", read(parts[1]));
console.log("\nID token, for the app:", A.id_token, "\n", read(idParts[1]));
console.log("\nRefresh token, for the auth server, with nothing to decode:", A.refresh_token);
console.log("\nChanged in the access token after a refresh:", changed.join(", "));
console.log(`\n${passed} checks passed`);
server.closeAllConnections(); server.close();
