# Refresh tokens: the code

The tested code from [How to Use Refresh Tokens](https://the-seasoned-programmer.com/blog/using-refresh-tokens) on [The
Seasoned Programmer](https://the-seasoned-programmer.com), and from the two videos below. It's plain Node.js with **no
dependencies**.

| 📺 Stop Signing Your Users Out | 📺 What's Inside Your Tokens? |
| --- | --- |
| [![Stop Signing Your Users Out on YouTube](https://img.youtube.com/vi/OAs398Jf44c/maxresdefault.jpg)](https://youtu.be/OAs398Jf44c) | [![What's Inside Your Tokens on YouTube](https://img.youtube.com/vi/m3jn0roZVOk/maxresdefault.jpg)](https://youtu.be/m3jn0roZVOk) |
| The client in [`examples/`](examples) | The sign-in in [`demo/`](demo) |

## What's here

| File | What it shows |
| --- | --- |
| [`examples/token-client.mjs`](examples/token-client.mjs) | The whole client: refresh a little early, one refresh at a time, save the new refresh token first, retry a lost answer once, and sign the user out only for `invalid_grant` |
| [`examples/memory-store.mjs`](examples/memory-store.mjs) | Tokens for one process, gone when it exits |
| [`examples/sqlite-store.mjs`](examples/sqlite-store.mjs) | Tokens shared by several processes, with a lock that a crash releases |
| [`examples/web-lock.mjs`](examples/web-lock.mjs) | The same lock for several browser tabs, with the Web Locks API |
| [`examples/usage.mjs`](examples/usage.mjs) | Calling an API without ever seeing a token |
| [`examples/authorize-request.txt`](examples/authorize-request.txt) | The sign-in request that asks for a refresh token |
| [`demo/tokens-explained.mjs`](demo/tokens-explained.mjs) | One sign-in from start to finish: the access, ID, and refresh token, what's inside each, a refresh, and signing out |

## Run it

You need [Node.js](https://nodejs.org) 24 or later.

```sh
npm run demo   # one sign-in, with its real tokens printed
npm test       # every check, then the demo
```

Paste the demo's access or ID token into the [JWT decoder](https://the-seasoned-programmer.com/jwt) to read it.

`usage.mjs` needs an auth server of your own: set `TOKEN_URL`, `REVOKE_URL` and `API_ORIGIN`, and call `signIn()` with
the token response after the code exchange.

## What the tests do

[`tests/server.mjs`](tests/server.mjs) is a small auth server and API that rotates refresh tokens and can be told to be
slow, unavailable, or to lose its answer. The tests run the client against it: wrong clocks, 100 calls at once, 503s, a
429 with `Retry-After`, lost responses, signing out during a refresh, and eight tabs or processes sharing one session.
Without the lock, those eight processes get the session revoked. CI runs everything on Node.js 24 and 26.

The servers here are for testing. They keep everything in memory and have no sign-in page, so don't use them as a real
auth server.

## Related

- [How to Use Refresh Tokens](https://the-seasoned-programmer.com/blog/using-refresh-tokens): the full article.
- [Short-Lived Access Tokens, Long-Lived Refresh Tokens](https://the-seasoned-programmer.com/blog/access-refresh-tokens):
  the server's side of the design.
- [Refresh Token Rotation](https://the-seasoned-programmer.com/blog/refresh-token-rotation): how reuse is detected.
- [`bff-sample`](https://github.com/TheSeasonedProgrammer/bff-sample): keeping tokens out of the browser altogether.

## License

[MIT](LICENSE)
