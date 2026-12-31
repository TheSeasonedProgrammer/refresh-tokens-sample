// A small auth server + API for the tests, in memory. Rotation with reuse detection; `leeway` seconds of overlap.
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";

export async function startServer(opts = {}) {
  const s = { leeway: 0, rotate: true, expiresIn: 600, delay: 0, offset: 0, fail: [], refreshes: 0, refreshTimes: [], api: [], revokedCalls: 0, sessions: [], access: new Map(), refresh: new Map(), ...opts };
  s.now = () => Date.now() + s.offset;
  const id = () => randomBytes(16).toString("base64url");
  const issue = (session, keep) => {
    const access_token = id();
    s.access.set(access_token, { session, exp: s.now() + s.expiresIn * 1000 });
    const body = { access_token, token_type: "Bearer", expires_in: s.expiresIn };
    if (!keep) { body.refresh_token = id(); s.refresh.set(body.refresh_token, { session, spentAt: null }); }
    return body;
  };
  s.login = () => { const session = { revoked: false }; s.sessions.push(session); return issue(session); };
  const server = createServer(async (req, res) => {
    let raw = ""; for await (const c of req) raw += c;
    const json = (status, body, headers = {}) => { res.writeHead(status, { "Content-Type": "application/json", ...headers }); res.end(JSON.stringify(body)); };
    if (req.url === "/token") {
      s.refreshes++; s.refreshTimes.push(Date.now());
      const f = s.fail.shift();
      if (f?.status) return json(f.status, f.body ?? {}, f.headers);
      const p = new URLSearchParams(raw);
      if (p.get("client_id") !== "orders-app") return json(401, { error: "invalid_client" });
      const t = s.refresh.get(p.get("refresh_token"));
      const bad = () => json(400, { error: "invalid_grant" });
      if (!t || t.session.revoked) return bad();
      if (t.spentAt !== null && s.now() - t.spentAt >= s.leeway * 1000) { t.session.revoked = true; return bad(); }
      if (s.rotate) t.spentAt ??= s.now();
      const body = issue(t.session, !s.rotate);
      if (s.delay) await new Promise((r) => setTimeout(r, s.delay));
      if (f?.lost) return req.socket.destroy(); // the refresh happened; the answer never arrives
      return json(200, body);
    }
    if (req.url === "/revoke") {
      s.revokedCalls++;
      if (s.revokeStatus) return json(s.revokeStatus, {});
      const t = s.refresh.get(new URLSearchParams(raw).get("token"));
      if (t) t.session.revoked = true;
      return json(200, {});
    }
    const a = s.access.get((req.headers.authorization ?? "").slice(7));
    const status = !a || a.exp <= s.now() ? 401 : req.url === "/admin" ? 403 : 200;
    s.api.push({ method: req.method, url: req.url, status, body: raw });
    json(status, status === 200 ? { orders: 3 } : {});
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  s.origin = `http://127.0.0.1:${server.address().port}`;
  s.urls = { tokenUrl: `${s.origin}/token`, revokeUrl: `${s.origin}/revoke`, apiOrigin: s.origin };
  s.close = () => { server.closeAllConnections(); server.close(); };
  return s;
}
