"""The library manages roles and permissions; listing and disabling users is the
application's own business, so it lives here."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth.models import Role, User
from fastapi_fullauth.adapters import SQLAlchemyAdapter
from fastapi_fullauth.dependencies import SuperUser


class AdminUserRead(BaseModel):
    id: UUID
    email: str
    display_name: str
    is_active: bool
    is_verified: bool
    is_superuser: bool
    roles: list[str]
    created_at: datetime


class ActiveUpdate(BaseModel):
    is_active: bool


def build_admin_router(
    adapter: SQLAlchemyAdapter, sessions: async_sessionmaker[AsyncSession]
) -> APIRouter:
    router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])

    @router.get("/users")
    async def list_users(caller: SuperUser, limit: int = 100) -> list[AdminUserRead]:
        async with sessions() as session:
            query = select(User).order_by(User.created_at).limit(min(limit, 100))
            users = (await session.scalars(query)).all()
        return [
            AdminUserRead(
                id=user.id,
                email=user.email,
                display_name=user.display_name,
                is_active=user.is_active,
                is_verified=user.is_verified,
                is_superuser=user.is_superuser,
                roles=sorted(role.name for role in user.roles),
                created_at=user.created_at,
            )
            for user in users
        ]

    @router.get("/roles")
    async def list_roles(caller: SuperUser) -> list[str]:
        async with sessions() as session:
            return list(await session.scalars(select(Role.name).order_by(Role.name)))

    @router.patch("/users/{user_id}", status_code=204)
    async def set_active(user_id: UUID, data: ActiveUpdate, caller: SuperUser) -> None:
        if user_id == caller.id:
            raise HTTPException(status_code=400, detail="You cannot disable your own account.")
        if await adapter.get_user_by_id(user_id) is None:
            raise HTTPException(status_code=404, detail="User not found")
        await adapter.update_user(user_id, {"is_active": data.is_active})
        if not data.is_active:
            # Enabling the account again must not bring its old sessions back.
            await adapter.revoke_all_user_refresh_tokens(user_id)

    return router
