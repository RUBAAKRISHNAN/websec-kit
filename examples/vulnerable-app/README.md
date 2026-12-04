# vulnerable-app

> **⚠️ INTENTIONALLY INSECURE, FOR LOCAL TESTING ONLY, NEVER DEPLOY.**

A small Express app with deliberate, textbook security flaws. It exists so
websec-kit's attack tests (`tests/attacks`) can prove each attack is real:
every attack must **succeed here** before the same test checks that
[`protected-app`](../protected-app) resists it.

Safety rules, enforced in code and tested:

- It listens on `127.0.0.1` only and refuses any other host.
- It refuses to start when `NODE_ENV=production`.
- It prints a loud warning banner on start.
- It makes no network calls. Its database is an in-memory SQLite database
  (Node's built-in `node:sqlite`) that disappears when it stops. The two
  accounts are demo accounts from `examples/shared/seed.js`.
- It is `"private": true` and is never part of a published package.

```sh
npm run build                          # once, for the workspace packages
npm start --workspace vulnerable-app   # http://127.0.0.1:3001 (PORT to change)
```

Node prints an `ExperimentalWarning` for `node:sqlite`; that is expected.

## The flaws, in plain words

| Route                 | Flaw                                                                                                | OWASP Top 10 |
| --------------------- | --------------------------------------------------------------------------------------------------- | ------------ |
| `POST /signup`        | Passwords are stored as unsalted SHA-1: fast to guess, same password = same hash.                   | A02          |
| `POST /login`         | The SQL query is glued together from the username, so `' OR '1'='1' --` logs in without a password. | A03          |
| `POST /login`         | No rate limit: passwords can be guessed at full speed.                                              | A07          |
| `POST /login`         | The session cookie is just the user id (`session=1`), unsigned: anyone can become anyone.           | A07          |
| `POST /login-nosql`   | JSON objects reach the query, so `{"$ne": null}` as the password matches every password.            | A03          |
| `GET /search?q=`      | The search term is concatenated into SQL, so `UNION SELECT` reads the users table.                  | A03          |
| `GET /comments`       | Stored comments are written into the page as raw HTML (stored XSS).                                 | A03          |
| `GET /greet?name=`    | The name from the URL is written into the page as raw HTML (reflected XSS).                         | A03          |
| `POST /profile/email` | No CSRF token: any website can change a logged-in user's email.                                     | A01          |
| `GET /notes/:id`      | Any logged-in user can read any note by changing the id (IDOR).                                     | A01          |
| `GET /boom`           | Errors are returned with their message and full stack trace.                                        | A05          |
| every route           | CORS reflects any `Origin` and allows credentials; `X-Powered-By` is sent; no security headers.     | A05          |
| every route           | Request bodies up to 10 MB are accepted.                                                            | A05          |

See [`protected-app`](../protected-app) for the same routes done safely.
