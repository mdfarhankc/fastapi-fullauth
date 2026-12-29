from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.articles.models import Article
from app.auth.schemas import UserCreate
from fastapi_fullauth import FullAuth
from fastapi_fullauth.core.crypto import ahash_password

PASSWORD = "demo-password"


@dataclass(frozen=True)
class Account:
    email: str
    name: str
    summary: str
    roles: tuple[str, ...] = ()
    superuser: bool = False


ACCOUNTS = (
    Account("admin@example.com", "Ada Admin", "Superuser: can do everything", superuser=True),
    Account("editor@example.com", "Eli Editor", "Writes and publishes articles", ("editor",)),
    Account("writer@example.com", "Wes Writer", "Writes articles, cannot publish", ("writer",)),
    Account("user@example.com", "Uma User", "Has no roles, can only read"),
)

# Nobody but the superuser can delete, which leaves something to grant in Admin.
ROLE_PERMISSIONS = {
    "editor": ("articles:write", "articles:publish"),
    "writer": ("articles:write",),
}

ARTICLES = (
    (
        "Office hours over the holidays",
        "The office is closed from 24 December to 2 January. For anything urgent, write to "
        "the support address and someone will answer within a day.",
        True,
    ),
    (
        "What changed in the January release",
        "Search is faster, exports keep their column order, and you can sign in with a passkey.",
        False,
    ),
)


async def ensure_demo_data(fullauth: FullAuth, sessions: async_sessionmaker[AsyncSession]) -> None:
    adapter = fullauth.adapter
    missing = [a for a in ACCOUNTS if not await adapter.get_user_by_email(a.email)]
    for account in missing:
        user = await adapter.create_user(
            UserCreate(email=account.email, password=PASSWORD, display_name=account.name),
            hashed_password=await ahash_password(PASSWORD),
        )
        await adapter.set_user_verified(user.id)
        if account.superuser:
            await adapter.update_user(user.id, {"is_superuser": True})
        for role in account.roles:
            await adapter.assign_role(user.id, role)
            for permission in ROLE_PERMISSIONS[role]:
                await adapter.assign_permission_to_role(role, permission)
        if "writer" in account.roles:
            async with sessions.begin() as session:
                for title, body, published in ARTICLES:
                    session.add(
                        Article(title=title, body=body, published=published, author_id=user.id)
                    )
