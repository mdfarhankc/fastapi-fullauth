# Full-Stack Example

[`examples/fullstack`](https://github.com/mdfarhankc/fastapi-fullauth/tree/main/examples/fullstack) is a React app and a FastAPI backend that use every feature of the library. Run it to see how a feature behaves before you add it, or copy from it when you do.

## Run it

With Docker:

```
git clone https://github.com/mdfarhankc/fastapi-fullauth
cd fastapi-fullauth/examples/fullstack
docker compose up --build
```

Open <http://localhost:8000>. Emails arrive at <http://localhost:8025>. The [README](https://github.com/mdfarhankc/fastapi-fullauth/tree/main/examples/fullstack#readme) also covers running it without Docker, connecting Google and GitHub, and deploying it.

A panel beside the app shows each API request and its answer, with passwords and tokens hidden.

## Accounts

| Email                | Can do                                                      |
| -------------------- | ----------------------------------------------------------- |
| `admin@example.com`  | Superuser: manages users, roles and permissions             |
| `editor@example.com` | Has the `editor` role: writes and publishes articles        |
| `writer@example.com` | Has the `writer` role: writes articles, cannot publish them |
| `user@example.com`   | Has no roles: can only read                                 |

All four use the password `demo-password`.

## Where to look in the code

| To see                                                            | Open                                                |
| ----------------------------------------------------------------- | --------------------------------------------------- |
| `FullAuth` set up with everything on                              | `backend/app/auth/setup.py`                         |
| Routes protected by role, permission and verified email           | `backend/app/access/router.py`                      |
| A feature whose actions each need a permission                    | `backend/app/articles/router.py`                    |
| Listing and disabling users, which the library leaves to you      | `backend/app/admin/router.py`                       |
| Tables and the first migration                                    | `backend/app/auth/models.py`, `backend/migrations/` |
| Refreshing a session without two tabs colliding, and CSRF headers | `frontend/src/api/client.ts`                        |
| Passkeys in the browser                                           | `frontend/src/api/passkeys.ts`                      |
| Asking for the password again before a sensitive change           | `frontend/src/components/use-presence.tsx`          |
| The OAuth redirect and return                                     | `frontend/src/api/oauth.ts`                         |
