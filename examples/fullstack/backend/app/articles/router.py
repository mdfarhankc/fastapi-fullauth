"""A small feature protected by permissions rather than roles. Which role grants
what is data, so an admin can change it without a deployment."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, StringConstraints
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.articles.models import Article
from app.auth.schemas import UserRead
from fastapi_fullauth.adapters import SQLAlchemyAdapter
from fastapi_fullauth.dependencies import CurrentUser, require_permission

WRITE = "articles:write"
PUBLISH = "articles:publish"
DELETE = "articles:delete"
ALL = [WRITE, PUBLISH, DELETE]

Writer = Annotated[UserRead, Depends(require_permission(WRITE))]
Publisher = Annotated[UserRead, Depends(require_permission(PUBLISH))]


class ArticleCreate(BaseModel):
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=5000)]


class ArticleUpdate(BaseModel):
    published: bool


class ArticleRead(ArticleCreate):
    id: UUID
    published: bool
    author: str
    created_at: datetime
    can_edit: bool


def _can_edit(article: Article, user: UserRead, held: list[str]) -> bool:
    """Writers may change their own drafts. Anything else needs someone who can
    publish, or a writer could change a published article without a review."""
    if WRITE not in held:
        return False
    return PUBLISH in held or (article.author_id == user.id and not article.published)


def _read(article: Article, user: UserRead, held: list[str]) -> ArticleRead:
    return ArticleRead(
        id=article.id,
        title=article.title,
        body=article.body,
        published=article.published,
        author=article.author.display_name or article.author.email,
        created_at=article.created_at,
        can_edit=_can_edit(article, user, held),
    )


def build_articles_router(
    adapter: SQLAlchemyAdapter, sessions: async_sessionmaker[AsyncSession]
) -> APIRouter:
    router = APIRouter(prefix="/api/v1/articles", tags=["Articles"])

    async def held_by(user: UserRead) -> list[str]:
        if user.is_superuser:
            return ALL
        return sorted(set(ALL).intersection(await adapter.get_user_permissions(user.id)))

    async def find(session: AsyncSession, article_id: UUID) -> Article:
        article = await session.get(Article, article_id)
        if article is None:
            raise HTTPException(status_code=404, detail="Article not found")
        return article

    @router.get("/permissions")
    async def my_permissions(user: CurrentUser) -> list[str]:
        """What the caller may do here, so the page can say so before they try."""
        return await held_by(user)

    @router.get("")
    async def list_articles(user: CurrentUser) -> list[ArticleRead]:
        """Published articles for everyone; drafts too for anyone who works on them."""
        query = select(Article).order_by(Article.created_at.desc()).limit(100)
        held = await held_by(user)
        if not held:
            query = query.where(Article.published)
        async with sessions() as session:
            return [_read(a, user, held) for a in await session.scalars(query)]

    @router.post("", status_code=201)
    async def write_article(data: ArticleCreate, user: Writer) -> ArticleRead:
        held = await held_by(user)
        async with sessions.begin() as session:
            article = Article(title=data.title, body=data.body, author_id=user.id)
            session.add(article)
            await session.flush()
            await session.refresh(article, ["author"])
            return _read(article, user, held)

    @router.put("/{article_id}")
    async def edit_article(
        article_id: UUID,
        data: ArticleCreate,
        user: Writer,
    ) -> ArticleRead:
        held = await held_by(user)
        async with sessions.begin() as session:
            article = await find(session, article_id)
            if not _can_edit(article, user, held):
                raise HTTPException(status_code=403, detail="You can only edit your own drafts")
            article.title, article.body = data.title, data.body
            return _read(article, user, held)

    @router.patch("/{article_id}")
    async def publish_article(
        article_id: UUID,
        data: ArticleUpdate,
        user: Publisher,
    ) -> ArticleRead:
        held = await held_by(user)
        async with sessions.begin() as session:
            article = await find(session, article_id)
            article.published = data.published
            return _read(article, user, held)

    @router.delete(
        "/{article_id}", status_code=204, dependencies=[Depends(require_permission(DELETE))]
    )
    async def delete_article(article_id: UUID) -> None:
        async with sessions.begin() as session:
            await session.delete(await find(session, article_id))

    return router
