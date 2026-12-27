from collections.abc import Callable, Coroutine
from typing import TYPE_CHECKING, Annotated, Any, cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import ValidationError

from fastapi_fullauth.exceptions import credentials_error
from fastapi_fullauth.types import TokenPayload, UserSchema, UserSchemaType

if TYPE_CHECKING:
    from fastapi_fullauth.fullauth import FullAuth

# shows the lock icon + "Bearer token" input in Swagger UI
_bearer_scheme = HTTPBearer(auto_error=False)


def get_fullauth(request: Request) -> "FullAuth":
    fullauth: FullAuth | None = getattr(request.app.state, "fullauth", None)
    if fullauth is None:
        raise RuntimeError(
            "FullAuth not initialized on app.state. Call fullauth.init_app(app), "
            "or fullauth.bind(app) if you mount the composable routers yourself, "
            "before the app handles requests."
        )
    return fullauth


FullAuthDep = Annotated["FullAuth", Depends(get_fullauth)]


async def _extract_optional_token(
    request: Request,
    fullauth: FullAuthDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
) -> str | None:
    if credentials is not None:
        return credentials.credentials
    # fallback to backends (cookie, etc.)
    for backend in fullauth.backends:
        token = await backend.read_token(request)
        if token is not None:
            return token
    return None


OptionalTokenDep = Annotated[str | None, Depends(_extract_optional_token)]


async def _extract_token(token: OptionalTokenDep) -> str:
    if token is None:
        raise credentials_error()
    return token


TokenDep = Annotated[str, Depends(_extract_token)]


async def current_token_payload(
    fullauth: FullAuthDep,
    token: TokenDep,
) -> TokenPayload:
    """Decoded access-token payload for the current request.

    Reads the token from the Authorization header or a cookie backend, validates
    it, and returns the TokenPayload - including any custom claims in ``extra``.
    Use this when you only need claims (no database hit); use ``current_user``
    when you need the user record.
    """
    from fastapi_fullauth.exceptions import TokenError

    try:
        payload = await fullauth.token_engine.decode_token(token, expected_type="access")
    except TokenError:
        raise credentials_error()

    # A session token must not carry a purpose (password-reset, email-verify,
    # oauth-state tokens are access-typed but purpose-scoped).
    if payload.extra.get("purpose"):
        raise credentials_error()

    return payload


TokenPayloadDep = Annotated[TokenPayload, Depends(current_token_payload)]


async def current_user(
    fullauth: FullAuthDep,
    payload: TokenPayloadDep,
) -> UserSchema:
    try:
        user_id = fullauth.adapter.parse_user_id(payload.sub)
    except (ValueError, ValidationError):
        raise credentials_error()

    user = await fullauth.adapter.get_user_by_id(user_id)
    if user is None or not user.is_active:
        raise credentials_error()

    return user


CurrentUser = Annotated[UserSchema, Depends(current_user)]


async def current_active_verified_user(
    user: CurrentUser,
) -> UserSchema:
    from fastapi_fullauth.exceptions import forbidden_error

    if not user.is_verified:
        raise forbidden_error()
    return user


async def current_superuser(
    user: CurrentUser,
) -> UserSchema:
    from fastapi_fullauth.exceptions import forbidden_error

    if not user.is_superuser:
        raise forbidden_error()
    return user


VerifiedUser = Annotated[UserSchema, Depends(current_active_verified_user)]
SuperUser = Annotated[UserSchema, Depends(current_superuser)]


def _typed(
    base_dependency: Callable[..., Any],
    user_schema: type[UserSchemaType],
) -> Callable[..., Coroutine[Any, Any, UserSchemaType]]:
    async def _dep(user: Annotated[UserSchema, Depends(base_dependency)]) -> UserSchemaType:
        # The adapter returns instances of the schema it was constructed with,
        # so when the app's schema matches this is a plain (honest) narrowing.
        return cast("UserSchemaType", user)

    return _dep


def typed_current_user(
    user_schema: type[UserSchemaType],
) -> Callable[..., Coroutine[Any, Any, UserSchemaType]]:
    """``current_user`` typed as your custom user schema.

    Runtime behavior is identical to ``current_user`` - the adapter already
    returns instances of the ``user_schema`` it was built with - but the
    dependency's return type becomes your subclass, so custom fields
    type-check without casts::

        CurrentUser = Annotated[MyUser, Depends(typed_current_user(MyUser))]

        @app.get("/me/display-name")
        async def display_name(user: CurrentUser) -> str:
            return user.display_name
    """
    return _typed(current_user, user_schema)


def typed_verified_user(
    user_schema: type[UserSchemaType],
) -> Callable[..., Coroutine[Any, Any, UserSchemaType]]:
    """``current_active_verified_user`` typed as your custom user schema."""
    return _typed(current_active_verified_user, user_schema)


def typed_superuser(
    user_schema: type[UserSchemaType],
) -> Callable[..., Coroutine[Any, Any, UserSchemaType]]:
    """``current_superuser`` typed as your custom user schema."""
    return _typed(current_superuser, user_schema)
