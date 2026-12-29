# API reference: cheatsheet

Single-page lookup for the public API. Deep details live in the topic-specific reference files.

## Top-level imports

```python
from fastapi_fullauth import (
    FullAuth,
    FullAuthConfig,
    PasswordValidator,
)
```

## Adapters

```python
from fastapi_fullauth.adapters.base import (
    AbstractUserAdapter,
    RoleAdapterMixin,
    PermissionAdapterMixin,
    OAuthAdapterMixin,
    PasskeyAdapterMixin,
)
from fastapi_fullauth.adapters.sqlmodel import SQLModelAdapter
from fastapi_fullauth.adapters.sqlalchemy import SQLAlchemyAdapter
```

### Model mixins (sqlmodel)

```python
from fastapi_fullauth.models.sqlmodel import (
    UserMixin, RefreshTokenMixin,
    RoleMixin, UserRoleMixin,
    PermissionMixin, RolePermissionMixin,
    OAuthAccountMixin,
    PasskeyMixin,
)
```

### Model mixins (sqlalchemy)

```python
from fastapi_fullauth.models.sqlalchemy import (
    UserMixin, RefreshTokenMixin,
    RoleMixin, UserRoleMixin,
    PermissionMixin, RolePermissionMixin,
    OAuthAccountMixin,
    PasskeyMixin,
)
```

Combine each with `table=True` (SQLModel) or your own `DeclarativeBase` (SQLAlchemy) to register a concrete table. Features you don't subclass never register a table.

## Types

```python
from fastapi_fullauth.types import (
    UserSchema,                # response/validation schema for users
    CreateUserSchema,          # registration body
    UserID,                    # UUID alias
    UserSchemaType,            # TypeVar bound=UserSchema, default=UserSchema
    CreateUserSchemaType,      # TypeVar bound=CreateUserSchema, default=CreateUserSchema
    TokenPair,                 # {access_token, refresh_token: str | None, token_type, expires_in}
    TokenPayload,              # decoded JWT (incl. family_id: str | None)
    RefreshToken,              # persisted refresh token (incl. user_agent, ip_address)
    RefreshTokenMeta,          # refresh token + metadata at creation time
    SessionInfo,               # one active session (a refresh-token family)
    OAuthAccount,              # OAuth account row
    OAuthUserInfo,             # what a provider returns
    PasskeyCredential,         # passkey row
    RouterName,                # Literal["auth", "profile", "verify", "admin", "oauth", "passkey", "sessions"]
    TokenClaimsBuilder,        # async callable for custom JWT claims
)
```

`TokenPair.refresh_token` is `str | None`: populated under the default bearer transport, `None` when a `CookieBackend` carries it in an HttpOnly cookie.

```python
class SessionInfo(BaseModel):
    family_id: str
    ip_address: str | None
    user_agent: str | None
    created_at: datetime    # first login in the family
    last_used_at: datetime  # most recent refresh
    expires_at: datetime
    current: bool = False   # the device making the request
```

## Dependencies

```python
from fastapi_fullauth.dependencies import (
    current_user,                   # any authenticated user
    current_active_verified_user,   # verified email required
    current_superuser,              # superuser required
    current_token_payload,          # decoded access-token payload, no DB hit
    get_fullauth,                   # access FullAuth instance in a dependency
    require_role,                   # require_role("admin")
    require_permission,             # require_permission("posts:create")
    CurrentUser, VerifiedUser, SuperUser,  # ready-made Annotated types (default UserSchema)
    typed_current_user,             # current_user typed as your UserSchema subclass
    typed_verified_user,
    typed_superuser,
)
```

With a custom user schema: `CurrentUser = Annotated[MyUser, Depends(typed_current_user(MyUser))]` - runtime-identical to `current_user`, but custom fields type-check.

Usage:

```python
@app.get("/me")
async def me(user=Depends(current_user)): ...

@app.delete("/thing", dependencies=[Depends(require_role("admin"))])
async def delete_thing(): ...
```

## Backends

```python
from fastapi_fullauth.backends import (
    AbstractBackend,
    BearerBackend,        # default
    CookieBackend,        # opt-in
)
```

Pass `backends=[...]` to `FullAuth(...)`. `BearerBackend` returns both tokens in the JSON body. `CookieBackend` carries the access token and the refresh token in two separate HttpOnly cookies (`fullauth_access`, `fullauth_refresh`), omits the refresh token from the body, and reads it back on `/refresh` and `/logout` (`handles_refresh_token = True`). The `refresh_path` arg scopes the refresh cookie (default `"/"`; set it to your auth prefix to send it only to the refresh/logout routes).

## OAuth

```python
from fastapi_fullauth.oauth import GitHubOAuthProvider, GoogleOAuthProvider
from fastapi_fullauth.oauth.base import OAuthProvider

fullauth = FullAuth(
    config=...,
    adapter=...,
    providers=[GitHubOAuthProvider(client_id=..., client_secret=..., redirect_uris=[...])],
)
```

## Flows (composable)

Direct use of the flow functions for custom routing:

```python
from fastapi_fullauth.flows.login import login
from fastapi_fullauth.flows.register import register
from fastapi_fullauth.flows.logout import logout
from fastapi_fullauth.flows.change_password import change_password
from fastapi_fullauth.flows.profile import validate_profile_updates
from fastapi_fullauth.flows.email_verify import (
    create_email_verification_token,
    verify_email,
)
from fastapi_fullauth.flows.password_reset import request_password_reset, reset_password
from fastapi_fullauth.flows.oauth import (
    oauth_callback,
    exchange_oauth_code,
    link_or_create_user,
    issue_oauth_tokens,
    generate_oauth_binding,   # client-held secret; required `binding=` on the state/callback flows
    build_authorization_url,
    generate_oauth_state,
    verify_oauth_state,
)
from fastapi_fullauth.flows.passkey import (
    begin_registration,
    complete_registration,
    begin_authentication,
    complete_authentication,
)
from fastapi_fullauth.flows.sessions import (
    list_sessions,
    revoke_session,
    revoke_other_sessions,
)
```

## Protection

```python
from fastapi_fullauth.protection.lockout import (
    LockoutManager,
    InMemoryLockoutManager,
    RedisLockoutManager,
    create_lockout,
    register_lockout_backend,
)
from fastapi_fullauth.protection.ratelimit import (
    AuthRateLimiter,
    RateLimiter,
    RedisRateLimiter,
    create_rate_limiter,
    register_rate_limiter_backend,
)
from fastapi_fullauth.protection.challenges import (
    ChallengeStore,
    InMemoryChallengeStore,
    RedisChallengeStore,
    create_challenge_store,
    register_challenge_store_backend,
)
```

## Core

```python
from fastapi_fullauth.core.tokens import TokenEngine, create_blacklist
from fastapi_fullauth.core.crypto import hash_password, verify_password, password_needs_rehash
# Async wrappers offload the CPU-bound hashing to a worker thread so it does not
# block the event loop; use these in async code (all built-in flows do):
from fastapi_fullauth.core.crypto import ahash_password, averify_password
from fastapi_fullauth.core.blacklist import (
    TokenBlacklist,
    InMemoryTokenBlacklist,
    RedisTokenBlacklist,
)
```

## Middleware

```python
from fastapi_fullauth.middleware.csrf import CSRFMiddleware
from fastapi_fullauth.middleware.ratelimit import RateLimitMiddleware
from fastapi_fullauth.middleware.security_headers import SecurityHeadersMiddleware
```

None of these are wired by `init_app()`; call `app.add_middleware(...)` yourself. The `CSRFMiddleware` constructor requires `secret` (≥ 32 chars); pass `fullauth.config.SECRET_KEY` or your own dedicated key.

## Hooks

Every hook is an async callable registered on `fullauth.hooks`:

| Event                     | Signature                                       |
|---------------------------|-------------------------------------------------|
| `after_register`          | `(user: UserSchema) -> None`                    |
| `after_login`             | `(user: UserSchema) -> None`                    |
| `after_logout`            | `(user_id: UserID) -> None`                     |
| `after_oauth_login`       | `(user, provider: str, is_new_user: bool) -> None` |
| `after_oauth_register`    | `(user, user_info: OAuthUserInfo) -> None`      |
| `send_verification_email` | `(email: str, token: str) -> None`              |
| `send_password_reset_email` | `(email: str, token: str) -> None`            |

```python
fullauth.hooks.on("send_verification_email", send_verification_email_async)
```

## Utilities

```python
from fastapi_fullauth.utils import (
    create_superuser,
    generate_secret_key,
    get_client_ip,
    normalize_email,
)
```

## Alembic env.py

The library doesn't own a metadata registry; point Alembic at your project's `Base.metadata` (or `SQLModel.metadata`):

```python
import app.models  # noqa: F401; registers all concrete tables
from app.core.db import Base

target_metadata = Base.metadata
```

## Exceptions

```python
from fastapi_fullauth.exceptions import (
    FullAuthError,              # base
    AuthenticationError,
    AccountLockedError,
    UserAlreadyExistsError,
    UserNotFoundError,
    TokenError,
    TokenExpiredError,
    TokenBlacklistedError,
    InvalidPasswordError,
    OAuthProviderError,
    UnknownFieldsError,
)

# HTTPExceptions the library answers with. Raise the functions, which build a new
# one each time; raising a shared instance leaks memory.
from fastapi_fullauth.exceptions import (
    credentials_error,          # 401
    forbidden_error,            # 403
    user_exists_error,          # 409
    oauth_error,                # 400
)
```

## Config: all settings

Grouped for readability. All read from env with `FULLAUTH_` prefix.

### Secrets / algorithm
- `SECRET_KEY: str | None = None`
- `ALGORITHM: str = "HS256"`
- `JWT_ISSUER: str | None = None`  (writes and requires `iss`)
- `JWT_AUDIENCE: str | None = None`  (writes and requires `aud`; unset means the claim is not checked, so it can be enabled on the issuing side first)

### Tokens
- `ACCESS_TOKEN_EXPIRE_MINUTES: int = 30`
- `REFRESH_TOKEN_EXPIRE_DAYS: int = 30`
- `REFRESH_TOKEN_ROTATION: bool = True`
- `JWT_LEEWAY_SECONDS: int = 30`
- `PASSWORD_RESET_EXPIRE_MINUTES: int = 15`
- `EMAIL_VERIFY_EXPIRE_MINUTES: int = 1440`

### Passwords
- `PASSWORD_HASH_ALGORITHM: "argon2id" | "bcrypt" = "argon2id"`
- `PASSWORD_MIN_LENGTH: int = 8`
- `PASSWORD_MAX_LENGTH: int = 4096`  (caps hashing work from an oversized body)

### Login
- `LOGIN_FIELD: str = "email"`
- `MFA_ENABLED: bool = False`  (inferred True when MFA_ISSUER is set)
- `MFA_ISSUER: str | None = None`  (shown beside the code in the authenticator; required when enabled)
- `MFA_PENDING_EXPIRE_SECONDS: int = 300`
- `REAUTH_MAX_AGE_SECONDS: int = 300`  (how recently credentials must have been checked for `DELETE /me`, setting a first password, changing two-factor, adding a passkey and linking a provider; the current password in the body proves it too)
- `PREVENT_LOGIN_TIMING_ATTACKS: bool = True`  (dummy verify on unknown-user path, matches configured algorithm)

### Lockout
- `LOCKOUT_ENABLED: bool = True`
- `LOCKOUT_BACKEND: "memory" | "redis" = "memory"`
- `MAX_LOGIN_ATTEMPTS: int = 5`
- `LOCKOUT_DURATION_MINUTES: int = 15`

### Rate limits
- `RATE_LIMIT_BACKEND: "memory" | "redis" = "memory"`  (used by `AuthRateLimiter` and `create_rate_limiter()`)
- `TRUSTED_PROXY_HEADERS: list[str] = []`
- `AUTH_RATE_LIMIT_ENABLED: bool = True`
- `AUTH_RATE_LIMITS: AuthRateLimits = AuthRateLimits()`  (fields `login=5`, `register=3`, `password_reset=3`, `passkey_auth=10`, `refresh=30`; pass `AuthRateLimits(login=...)` or env JSON `{"login": ...}`)
- `AUTH_RATE_LIMIT_WINDOW_SECONDS: int = 60`

### Redis
- `REDIS_URL: str | None = None`

### Blacklist
- `BLACKLIST_ENABLED: bool = True`
- `BLACKLIST_BACKEND: "memory" | "redis" = "memory"`

### Middleware
- `CSRFMiddleware(secret=...)` takes its signing key directly (≥ 32 chars); there's no config field. Pass `config.SECRET_KEY` or your own key.
- Middleware is opt-in: `app.add_middleware(SecurityHeadersMiddleware | CSRFMiddleware | RateLimitMiddleware)`. `init_app()` does not wire anything.

### Cookies (constructor args on `CookieBackend`, not config)
- `CookieBackend(config, *, name="fullauth_access", refresh_name="fullauth_refresh", refresh_path="/", secure=True, httponly=True, samesite="lax", domain=None)`
- Carries both tokens in HttpOnly cookies; `refresh_path` scopes the refresh cookie (set it to your auth prefix, e.g. `"/api/v1/auth"`, to limit where the browser sends it).

### OAuth
- `OAUTH_STATE_EXPIRE_SECONDS: int = 300`
- `OAUTH_AUTO_LINK_BY_EMAIL: bool = True`
- `OAUTH_PKCE_ENABLED: bool = True`

### Registration hardening
- `PREVENT_REGISTRATION_ENUMERATION: bool = True`  (register always answers 202 + generic message)

### Passkeys
- `PASSKEY_ENABLED: bool = False`
- `PASSKEY_RP_ID: str | None = None`
- `PASSKEY_RP_NAME: str | None = None`
- `PASSKEY_ORIGINS: list[str] = []`
- `PASSKEY_CHALLENGE_BACKEND: "memory" | "redis" = "memory"`
- `PASSKEY_CHALLENGE_TTL: int = 60`
- `PASSKEY_REQUIRE_USER_VERIFICATION: bool = True`

### Routing
- `API_PREFIX: str = "/api/v1"`
- `AUTH_ROUTER_PREFIX: str = "/auth"`
- `ROUTER_TAGS: list[str] = ["Auth"]`

## `FullAuth` public methods

- `init_app(app, *, include_routers=None)`: bind + mount routers. `include_routers=None` mounts every available router; pass a list (e.g. `["auth", "profile"]`) to opt in selectively. Does **not** add middleware. Idempotent.
- `bind(app)`: sets `app.state.fullauth`.
- `check_auth_rate_limit(route_name, client_ip)`: manual hit for custom routes.
- `get_custom_claims(user)`: returns extra JWT claims, validates reserved keys.
- Router properties: `router`, `auth_router`, `profile_router`, `verify_router`, `admin_router`, `oauth_router`, `passkey_router`, `sessions_router`.
- Attributes: `config`, `adapter`, `backends`, `token_engine`, `lockout`, `auth_rate_limiter`, `challenge_store`, `password_validator`, `on_create_token_claims`, `hooks`, `oauth_providers`.

## Built-in HTTP routes

Default prefix `/api/v1/auth`:

| Method | Path                              | Router   | Auth required |
|--------|-----------------------------------|----------|---------------|
| POST   | `/register`                       | auth     | no            |
| POST   | `/login`                          | auth     | no            |
| POST   | `/logout`                         | auth     | yes           |
| POST   | `/refresh`                        | auth     | (refresh)     |
| GET    | `/sessions`                       | sessions | yes           |
| DELETE | `/sessions/{family_id}`           | sessions | yes           |
| POST   | `/sessions/revoke-others`         | sessions | yes           |
| GET    | `/me`                             | profile  | yes           |
| GET    | `/me/verified`                    | profile  | yes (verified)|
| PATCH  | `/me`                             | profile  | yes           |
| DELETE | `/me`                             | profile  | yes + recent  |
| POST   | `/change-password`                | profile  | yes (+ recent, for a first password) |
| POST   | `/verify-email/request`           | verify   | yes           |
| POST   | `/verify-email/confirm`           | verify   | no            |
| POST   | `/password-reset/request`         | verify   | no            |
| POST   | `/password-reset/confirm`         | verify   | no            |
| POST   | `/admin/assign-role`              | admin    | superuser     |
| POST   | `/admin/remove-role`              | admin    | superuser     |
| POST   | `/admin/assign-permission`        | admin    | superuser     |
| POST   | `/admin/remove-permission`        | admin    | superuser     |
| GET    | `/admin/role-permissions/{role_name}` | admin | superuser    |
| GET    | `/oauth/providers`                | oauth    | no            |
| GET    | `/oauth/{provider}/authorize`     | oauth    | no            |
| POST   | `/oauth/{provider}/callback`      | oauth    | no            |
| GET    | `/oauth/{provider}/link/authorize`| oauth    | yes + recent  |
| POST   | `/oauth/{provider}/link/authorize`| oauth    | yes + `current_password` |
| POST   | `/oauth/{provider}/link/callback` | oauth    | yes           |
| GET    | `/oauth/accounts`                 | oauth    | yes           |
| DELETE | `/oauth/accounts/{provider}`      | oauth    | yes           |
| GET    | `/mfa`                            | mfa      | yes           |
| POST   | `/mfa/enroll`                     | mfa      | yes + recent  |
| POST   | `/mfa/confirm`                    | mfa      | yes           |
| DELETE | `/mfa`                            | mfa      | yes + recent  |
| POST   | `/mfa/verify`                     | mfa      | pending token |
| POST   | `/passkeys/register/begin`        | passkey  | yes + recent  |
| POST   | `/passkeys/register/complete`     | passkey  | yes           |
| POST   | `/passkeys/authenticate/begin`    | passkey  | no            |
| POST   | `/passkeys/authenticate/complete` | passkey  | no            |
| GET    | `/passkeys`                       | passkey  | yes           |
| DELETE | `/passkeys/{id}`                  | passkey  | yes           |
