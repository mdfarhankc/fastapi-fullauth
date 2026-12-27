from collections.abc import AsyncIterator, Callable
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from app.auth.setup import CSRF_COOKIE
from app.core.config import Settings
from app.main import create_app
from httpx import ASGITransport, AsyncClient

BACKEND = Path(__file__).parent.parent


@pytest.fixture
def alembic_config(tmp_path: Path) -> Config:
    config = Config(BACKEND / "alembic.ini")
    config.attributes["database_url"] = f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}"
    return config


@pytest.fixture
def settings(alembic_config: Config, tmp_path: Path) -> Settings:
    """A demo app on a database built by the real migrations."""
    command.upgrade(alembic_config, "head")
    site = tmp_path / "dist"
    (site / "assets").mkdir(parents=True)
    (site / "index.html").write_text("<title>demo</title>")
    return Settings(
        environment="demo",
        public_url="http://localhost:8000",
        database_url=alembic_config.attributes["database_url"],
        static_dir=str(site),
    )


class Browser(AsyncClient):
    """Sends the CSRF header the way the frontend does."""

    async def request(self, method, url, **kwargs):  # type: ignore[no-untyped-def]
        token = self.cookies.get(CSRF_COOKIE)
        headers = {"X-CSRF-Token": token} if token else {}
        kwargs["headers"] = {**headers, **(kwargs.get("headers") or {})}
        return await super().request(method, url, **kwargs)


@pytest.fixture
async def new_browser(settings: Settings) -> AsyncIterator[Callable[[], Browser]]:
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        yield lambda: Browser(transport=ASGITransport(app=app), base_url=settings.public_url)


@pytest.fixture
async def browser(new_browser: Callable[[], Browser]) -> Browser:
    client = new_browser()
    await client.get("/api/v1/meta")
    return client
