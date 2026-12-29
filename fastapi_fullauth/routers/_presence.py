from typing import TYPE_CHECKING

from fastapi import HTTPException, Request

from fastapi_fullauth.exceptions import AuthenticationError
from fastapi_fullauth.flows.reauth import verify_recent_auth
from fastapi_fullauth.types import TokenPayload, UserSchema

if TYPE_CHECKING:
    from fastapi_fullauth.fullauth import FullAuth


async def require_presence(
    fullauth: "FullAuth",
    request: Request,
    user: UserSchema,
    payload: TokenPayload,
    current_password: str | None = None,
) -> None:
    """Answer 403 unless the caller proves they are present, not just signed in.

    Every route that adds or removes a way into an account goes through here, so
    none of them can forget the rate limit: the password check is an oracle for
    whoever holds the access token.
    """
    if current_password:
        await fullauth.enforce_rate_limit(request, "reauth")
    try:
        await verify_recent_auth(
            payload,
            hashed_password=await fullauth.adapter.get_hashed_password(user.id),
            current_password=current_password,
            max_age_seconds=fullauth.config.REAUTH_MAX_AGE_SECONDS,
            max_password_length=fullauth.config.PASSWORD_MAX_LENGTH,
        )
    except AuthenticationError as e:
        raise HTTPException(status_code=403, detail=str(e)) from e
