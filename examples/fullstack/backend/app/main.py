from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.access.router import router as access_router
from app.admin.router import build_admin_router
from app.articles.router import build_articles_router
from app.auth.providers import build_providers
from app.auth.setup import CSRF_COOKIE, build_fullauth
from app.core.config import Settings
from app.core.db import build_engine
from app.core.mail import InboxMailer, build_mailer
from app.core.spa import build_spa_router
from app.demo.accounts import ACCOUNTS, PASSWORD, ensure_demo_data
from app.demo.provider import DemoProvider
from app.demo.router import build_demo_router
from fastapi_fullauth.middleware import CSRFMiddleware, SecurityHeadersMiddleware


class DemoAccountRead(BaseModel):
    email: str
    summary: str


class DemoInfo(BaseModel):
    accounts: list[DemoAccountRead]
    password: str = PASSWORD
    # Set when Mailpit catches the mail; otherwise the app shows its own inbox.
    mail_ui_url: str | None = None


class Meta(BaseModel):
    demo: DemoInfo | None = None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    engine = build_engine(settings.database_url)
    mailer = build_mailer(settings)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    providers = build_providers(settings)
    fullauth = build_fullauth(settings, sessions, mailer, providers)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if settings.demo:
            await ensure_demo_data(fullauth, sessions)
        yield
        await engine.dispose()

    app = FastAPI(
        title="FullAuth",
        lifespan=lifespan,
        docs_url="/api/docs" if settings.demo else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if settings.demo else None,
    )
    app.add_middleware(
        CSRFMiddleware,
        secret=settings.secret_key.get_secret_value(),
        cookie_name=CSRF_COOKIE,
        cookie_secure=not settings.demo,
        trusted_origins=[settings.public_url],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    fullauth.init_app(app)

    @app.get("/api/v1/meta", tags=["App"])
    async def read_meta() -> Meta:
        """What the frontend needs before anyone signs in."""
        if not settings.demo:
            return Meta()
        accounts = [DemoAccountRead(email=a.email, summary=a.summary) for a in ACCOUNTS]
        return Meta(demo=DemoInfo(accounts=accounts, mail_ui_url=settings.mail_ui_url))

    @app.get("/api/health", tags=["App"])
    async def health() -> dict[str, str]:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
        return {"status": "ok"}

    app.include_router(access_router)
    app.include_router(build_admin_router(fullauth.adapter, sessions))
    app.include_router(build_articles_router(fullauth.adapter, sessions))
    if settings.demo:
        provider = next(p for p in providers if isinstance(p, DemoProvider))
        inbox = mailer if isinstance(mailer, InboxMailer) else None
        app.include_router(build_demo_router(provider, inbox))

    # Missing while the frontend runs on the Vite dev server.
    if Path(settings.static_dir).is_dir():
        app.include_router(build_spa_router(settings.static_dir))
    return app
