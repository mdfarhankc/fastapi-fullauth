# Full-stack example

A React app and a FastAPI backend that use every feature of fastapi-fullauth. Try the features here before adding the library to your own project.

## Run it

### With Docker

```bash
docker compose up --build
```

Open <http://localhost:8000>. This starts the app with PostgreSQL, Redis and Mailpit, a mail server that keeps every email instead of sending it. Read the mail at <http://localhost:8025>.

If a port is taken: `PORT=8080 MAIL_PORT=8026 docker compose up --build`. To stop and delete the demo's data: `docker compose down --volumes`.

### Without Docker

You need [uv](https://docs.astral.sh/uv/) and Node.js 22 or newer.

```bash
cd frontend && npm ci && npm run build
cd ../backend && uv run python -m app.demo
```

Open <http://localhost:8000>. Data is kept in `backend/demo.db`, and emails appear on the app's Inbox page.

Use `localhost`, not `127.0.0.1`. Passkeys and the CSRF check are tied to the exact address.

## What to try

The sign-in page has a button for each ready-made account. The password is `demo-password`.

| Account | Role |
|---|---|
| `admin@example.com` | Superuser |
| `editor@example.com` | `editor`, which grants `articles:write` and `articles:publish` |
| `writer@example.com` | `writer`, which grants `articles:write` |
| `user@example.com` | None |

- **Roles and permissions.** Open Articles as each account: everyone reads, writers can add articles and edit their own drafts, editors can also publish and edit everything. Only the admin can delete, until you tick "Delete articles" for the `editor` role in Admin. Hiding buttons is only for looks, the API checks every request; Access calls one route for each kind of rule and shows the refusals.
- **Email links.** Create an account, open the link from the inbox, then reset the password.
- **Two-factor.** Turn it on under Security with any authenticator app, then sign out and in. Recovery codes work too.
- **Passkeys.** Add one under Security, sign out, and choose "Use a passkey". Your computer may also list passkeys from other projects on `localhost`; type your email first to see only that account's. Passkeys saved before `docker compose down --volumes` stop working, so remove those in your system settings.
- **OAuth.** "Demo provider" stands in for Google and GitHub and lets you be anyone. Try the address of an existing account without a confirmed email to see it refused. `.env.example` shows how to connect the real ones.
- **Sessions.** Sign in from a private window, then sign that session out under Security.
- **Confirming it's you.** Five minutes after signing in, turning on two-factor or adding a passkey asks for the password again.

The panel on the right shows each request and answer. Open an entry to read it, or hide the panel with the button beside the theme switch. In demo mode the API's own docs are at <http://localhost:8000/api/docs>.

## Layout

```
backend/
  app/core/      settings, database, mail, serving the built frontend
  app/auth/      models, schemas and the FullAuth setup
  app/access/    one route per kind of access rule
  app/articles/  a feature protected by permissions
  app/admin/     listing and disabling users
  app/demo/      ready-made accounts, inbox and stand-in OAuth provider
  migrations/    Alembic
frontend/
  src/api/       every request, session refresh, passkeys, OAuth
  src/session/   who is signed in
  src/pages/     one file per page
  src/components/ shared pieces; ui/ holds the shadcn/ui components
  src/shell/     navigation and the request panel
  e2e/           browser tests
```

The backend serves the built frontend, so everything has one address and the session can live in `HttpOnly` cookies that page scripts cannot read.

## Work on it

Run the backend as above, but tell it the address you will open:

```bash
cd backend && APP_PUBLIC_URL=http://localhost:5173 uv run python -m app.demo
cd frontend && npm run dev
```

Open <http://localhost:5173>. Vite reloads the page as you edit and passes API requests to the backend.

In PowerShell, set the variable first: `$env:APP_PUBLIC_URL = "http://localhost:5173"`.

After changing a model: `APP_ENVIRONMENT=demo uv run alembic revision --autogenerate -m "describe it"`.

## Tests

```bash
cd backend && uv run pytest
cd frontend && npm run typecheck && npm run lint && npm test
```

The browser tests start their own backend. They need the built frontend and a browser:

```bash
cd frontend
npx playwright install chromium
npm run build && npm run e2e
```

To run them against the Docker setup, start it with the test settings first:

```bash
docker compose -f compose.yml -f compose.test.yml up --build --detach --wait
cd frontend && E2E_URL=http://localhost:8000 npm run e2e
```

Against a stack that keeps running, wait a minute between runs. The second one otherwise meets the rate limits.

## Deploy it

`compose.yml` is for the demo. The same image runs in production, which is its default: without `APP_ENVIRONMENT=demo` there are no ready-made accounts, inbox or stand-in provider, and it refuses to start until these are set.

| Setting | Value |
|---|---|
| `APP_PUBLIC_URL` | The `https://` address people open |
| `APP_SECRET_KEY` | 32 or more random characters: `openssl rand -hex 32` |
| `APP_DATABASE_URL` | `postgresql+asyncpg://user:password@host/name` |
| `APP_REDIS_URL` | `redis://host:6379/0` |
| `APP_SMTP_HOST` | Your mail server. Also `APP_SMTP_PORT`, `APP_SMTP_USERNAME`, `APP_SMTP_PASSWORD` and `APP_MAIL_FROM` |
| `APP_TRUSTED_PROXIES` | How many reverse proxies stand in front, usually `1`. With `0` behind a proxy, all visitors share one rate limit |

Run `alembic upgrade head` once per release, before starting the new containers. HTTPS is up to your proxy.

Nobody is a superuser at first. Create your account in the app, then set `is_superuser` on its row in `fullauth_users`.
