from typing import Annotated

from fastapi import APIRouter, Depends

from fastapi_fullauth import UserSchema
from fastapi_fullauth.dependencies import CurrentUser, require_role

router = APIRouter(prefix="/api/v1")

AdminDep = Annotated[UserSchema, Depends(require_role("admin"))]


@router.get("/dashboard")
async def dashboard(user: CurrentUser):
    return {"msg": "welcome", "user": user}


@router.get("/admin")
async def admin_only(user: AdminDep):
    return {"msg": "admin area", "user": user}
