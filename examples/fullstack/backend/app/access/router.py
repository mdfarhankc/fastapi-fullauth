"""One route per kind of access rule, so each can be tried from any account."""

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from fastapi_fullauth.dependencies import (
    CurrentUser,
    SuperUser,
    VerifiedUser,
    current_token_payload,
    require_permission,
    require_role,
)
from fastapi_fullauth.types import TokenPayload

router = APIRouter(prefix="/api/v1/access", tags=["Access"])


class Allowed(BaseModel):
    detail: str


@router.get("/signed-in")
async def signed_in(user: CurrentUser) -> Allowed:
    return Allowed(detail="You are signed in.")


@router.get("/verified")
async def verified(user: VerifiedUser) -> Allowed:
    return Allowed(detail="Your email address is verified.")


@router.get("/editor", dependencies=[Depends(require_role("editor"))])
async def editor() -> Allowed:
    return Allowed(detail="You have the editor role.")


@router.get("/publish", dependencies=[Depends(require_permission("articles:publish"))])
async def publish() -> Allowed:
    return Allowed(detail="One of your roles grants articles:publish.")


@router.get("/superuser")
async def superuser(user: SuperUser) -> Allowed:
    return Allowed(detail="You are a superuser.")


@router.get("/token")
async def token(payload: TokenPayload = Depends(current_token_payload)) -> dict[str, Any]:
    """The claims inside the caller's access token. This route never looks the user up."""
    return payload.model_dump(mode="json", exclude={"jti", "family_id"})
