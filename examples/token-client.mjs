// token-client.mjs: everything an app does with a refresh token. No packages.
export class SignInRequired extends Error {} // the session is over: send the user to sign in
export class RefreshUnavailable extends Error {} // the auth server can't answer right now: try again later

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// client: { client_id } for a public client, plus client_secret for a confidential one.
// store:  read(), write(tokens), clear(), and lock(fn), which runs fn while no other tab or process can.
export function createTokenClient({ tokenUrl, revokeUrl, apiOrigin, client, store, now = Date.now, timeoutMs = 8_000 }) {
  let queue = Promise.resolve();
  let pausedUntil = 0; // after a failed refresh, leave the auth server alone until then

  // One at a time in this process (the queue), and across tabs or processes (the store's lock).
  function exclusive(fn) {
    const result = queue.then(() => store.lock(fn));
    queue = result.catch(() => {});
    return result;
  }

  const post = (url, params) =>
    fetch(url, { method: "POST", body: new URLSearchParams({ ...params, ...client }), signal: AbortSignal.timeout(timeoutMs) });

  function save(body, sentAt, oldRefreshToken) {
    const lifetime = (body.expires_in ?? 300) * 1000;
    store.write({
      accessToken: body.access_token,
      refreshToken: body.refresh_token ?? oldRefreshToken, // no new one in the response: keep using the old one
      expiresAt: sentAt + lifetime,
      refreshAt: sentAt + lifetime - Math.min(60_000, lifetime / 5), // a little early, but never all of a short lifetime
    });
  }

  const usable = (tokens, rejected) => tokens.accessToken !== rejected && now() < tokens.refreshAt;

  // rejected: an access token the API just refused, so it isn't handed out again.
  async function getAccessToken(rejected) {
    const tokens = store.read();
    if (!tokens) throw new SignInRequired("not signed in");
    if (usable(tokens, rejected)) return tokens.accessToken;
    return exclusive(() => refresh(rejected));
  }

  async function refresh(rejected) {
    const tokens = store.read(); // read again: someone may have refreshed, or signed out, while we waited
    if (!tokens) throw new SignInRequired("signed out");
    if (usable(tokens, rejected)) return tokens.accessToken;

    let status = 0, body = {}, retryAfter;
    for (let attempt = 1; now() >= pausedUntil && attempt <= 2; attempt++) {
      if (attempt === 2) await sleep(250 + Math.random() * 500);
      const sentAt = now();
      try {
        const res = await post(tokenUrl, { grant_type: "refresh_token", refresh_token: tokens.refreshToken });
        status = res.status;
        retryAfter = Number(res.headers.get("retry-after"));
        body = await res.json();
      } catch {
        if (status < 400) status = 0; // no answer, or half of one: we don't know whether the token was spent
        body = {};
      }
      if (status === 200 && body.access_token) {
        save(body, sentAt, tokens.refreshToken); // before anyone uses the new access token
        return store.read().accessToken;
      }
      if (status !== 0 && status < 500) break; // a clear answer: asking again won't change it
    }

    if (body.error === "invalid_grant") {
      store.clear();
      throw new SignInRequired("the refresh token is expired, revoked or already used");
    }
    if (status === 0 || status === 429 || status >= 500) {
      if (now() >= pausedUntil) pausedUntil = now() + (retryAfter || 5) * 1000;
      if (tokens.accessToken !== rejected && now() < tokens.expiresAt) return tokens.accessToken; // still good
      throw new RefreshUnavailable("can't refresh right now");
    }
    throw new Error(`refresh refused: ${status} ${body.error}`); // invalid_client, invalid_scope...: our bug, not the user's
  }

  // fetch() for the API: adds the token, and answers one 401 with one refresh and one retry.
  async function apiFetch(path, init = {}) {
    const url = new URL(path, apiOrigin);
    if (url.origin !== apiOrigin) throw new Error(`won't send the token to ${url.origin}`);
    const send = (token) => {
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return fetch(url, { ...init, headers });
    };
    const token = await getAccessToken();
    const res = await send(token);
    if (res.status !== 401) return res; // a 403 comes back as it is: a new token would have the same permissions
    await res.body?.cancel();
    return send(await getAccessToken(token));
  }

  // After the code exchange: pass the token response, and the time just before that request was sent.
  const signIn = (body, sentAt = now()) => exclusive(async () => save(body, sentAt));

  // Sign out here first, then tell the auth server (RFC 7009). Returns false if it couldn't be told.
  const signOut = () =>
    exclusive(async () => {
      const tokens = store.read();
      store.clear();
      if (!tokens) return true;
      try {
        return (await post(revokeUrl, { token: tokens.refreshToken, token_type_hint: "refresh_token" })).ok;
      } catch {
        return false;
      }
    });

  return { getAccessToken, apiFetch, signIn, signOut };
}
