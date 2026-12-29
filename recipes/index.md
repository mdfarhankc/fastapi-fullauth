# Recipes

End-to-end examples that combine several customization seams. Each one is self-contained - copy it and adjust. For the individual building blocks, see [Customization](https://mdfarhankc.github.io/fastapi-fullauth/customization/index.md).

## Multi-tenant SaaS

Give every user a `tenant_id`, stamp it into the JWT, and read it on each request without a database lookup. This combines a [custom field](https://mdfarhankc.github.io/fastapi-fullauth/adapters/#custom-schemas), [custom claims](https://mdfarhankc.github.io/fastapi-fullauth/auth/custom-claims/index.md), and a [custom dependency](https://mdfarhankc.github.io/fastapi-fullauth/auth/dependencies/#current_token_payload).

Never take the tenant from the registration body

`POST /register` is public. If `tenant_id` is a field on your create schema, anyone can register into any tenant by naming it. The server has to decide the tenant.

**1. Add the column to your model**

Every new account starts in a tenant of its own:

```
from uuid import uuid4

from sqlmodel import Field, Relationship

from fastapi_fullauth.models.sqlmodel import RefreshTokenMixin, UserMixin


class RefreshToken(RefreshTokenMixin, table=True):
    pass


class User(UserMixin, table=True):
    tenant_id: str = Field(default_factory=lambda: str(uuid4()), index=True)
    refresh_tokens: list[RefreshToken] = Relationship()
```

**2. Extend the read schema**

It exposes `tenant_id` and protects it from `PATCH /me`. Leave the create schema alone, so a `tenant_id` sent to `/register` is ignored.

```
from typing import ClassVar

from fastapi_fullauth import UserSchema


class TenantUser(UserSchema):
    tenant_id: str = ""
    PROTECTED_FIELDS: ClassVar[set[str]] = UserSchema.PROTECTED_FIELDS | {"tenant_id"}
```

**3. Wire the adapter and stamp the claim**

```
from typing import Any

from fastapi_fullauth import FullAuth, FullAuthConfig
from fastapi_fullauth.adapters import SQLModelAdapter


adapter = SQLModelAdapter(
    session_maker=session_maker,
    user_model=User,
    refresh_token_model=RefreshToken,
    user_schema=TenantUser,
)


async def add_claims(user: TenantUser) -> dict[str, Any]:
    return {"tenant_id": user.tenant_id}


fullauth = FullAuth(
    adapter=adapter,
    config=FullAuthConfig(SECRET_KEY="your-secret-key"),
    on_create_token_claims=add_claims,
)
```

Every issued access token now carries the tenant in `extra`.

To move someone into an existing tenant, do it from a route that has checked they were invited:

```
await fullauth.adapter.update_user(user.id, {"tenant_id": invite.tenant_id})
```

Have the client refresh afterwards so its token picks up the new tenant.

**4. Read the tenant on each request**

```
from typing import Annotated

from fastapi import Depends
from fastapi_fullauth.dependencies import current_token_payload
from fastapi_fullauth.types import TokenPayload


async def current_tenant(payload: Annotated[TokenPayload, Depends(current_token_payload)]) -> str:
    return payload.extra["tenant_id"]


CurrentTenant = Annotated[str, Depends(current_tenant)]


@app.get("/dashboard")
async def dashboard(tenant: CurrentTenant):
    return {"tenant": tenant}
```

Because the tenant comes from the signed token, there's no database hit per request. Note the [staleness window](https://mdfarhankc.github.io/fastapi-fullauth/auth/custom-claims/#when-claims-are-generated): a tenant change is picked up on the next token refresh, not instantly.

## Log in with a username instead of email

Email stays the account identifier (it's what verification and password reset use), but users sign in with a username.

**1. Add a `username` column and create field**

```
from sqlmodel import Field, Relationship

from fastapi_fullauth import CreateUserSchema
from fastapi_fullauth.models.sqlmodel import RefreshTokenMixin, UserMixin


class RefreshToken(RefreshTokenMixin, table=True):
    pass


class User(UserMixin, table=True):
    username: str = Field(unique=True, index=True)
    refresh_tokens: list[RefreshToken] = Relationship()


class UsernameCreate(CreateUserSchema):
    username: str
```

**2. Point login at the username field**

```
from fastapi_fullauth import FullAuth, FullAuthConfig
from fastapi_fullauth.adapters import SQLModelAdapter


adapter = SQLModelAdapter(
    session_maker=session_maker,
    user_model=User,
    refresh_token_model=RefreshToken,
    create_user_schema=UsernameCreate,
)

fullauth = FullAuth(
    adapter=adapter,
    config=FullAuthConfig(SECRET_KEY="your-secret-key", LOGIN_FIELD="username"),
)
```

`POST /register` takes `email`, `password`, and `username`; `POST /login` now takes `username` and `password`. The built-in adapters resolve any model column, so no adapter code is needed. On a [custom adapter](https://mdfarhankc.github.io/fastapi-fullauth/adapters/custom/index.md), override `get_user_by_field` to handle the new field.

## More

- **Send verification and reset emails** - register `send_verification_email` / `send_password_reset_email` [hooks](https://mdfarhankc.github.io/fastapi-fullauth/auth/hooks/#sending-emails).
- **Enforce password strength** - configure a [PasswordValidator](https://mdfarhankc.github.io/fastapi-fullauth/auth/passwords/#custom-rules).
- **Use a non-SQL database** - implement the [adapter interface](https://mdfarhankc.github.io/fastapi-fullauth/adapters/custom/index.md).
- **Cookie-based SPA auth** - switch to the cookie backend in [Frontend integration](https://mdfarhankc.github.io/fastapi-fullauth/frontend-integration/index.md).
