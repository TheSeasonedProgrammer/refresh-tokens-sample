// usage.mjs: the calling code never sees a token.
import { createTokenClient, RefreshUnavailable, SignInRequired } from "./token-client.mjs";
import { sqliteStore } from "./sqlite-store.mjs";

const auth = createTokenClient({
  tokenUrl: process.env.TOKEN_URL,
  revokeUrl: process.env.REVOKE_URL,
  apiOrigin: process.env.API_ORIGIN,
  client: { client_id: "orders-app" },
  store: sqliteStore("session.db"),
});

try {
  const res = await auth.apiFetch("/orders");
  console.log(res.status, await res.text());
} catch (err) {
  if (err instanceof SignInRequired) console.log("Please sign in again.");
  else if (err instanceof RefreshUnavailable) console.log("The sign-in service isn't answering. You're still signed in; try again soon.");
  else throw err;
}
