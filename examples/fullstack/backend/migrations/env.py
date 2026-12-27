import asyncio

import app.articles.models  # noqa: F401 - registers the tables on Base.metadata
import app.auth.models  # noqa: F401
from alembic import context
from app.core.config import Settings
from app.core.db import Base, build_engine
from sqlalchemy import Connection


def run(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=Base.metadata,
        # SQLite cannot alter most columns in place, so rebuild the table there.
        render_as_batch=connection.dialect.name == "sqlite",
    )
    with context.begin_transaction():
        context.run_migrations()


async def main() -> None:
    url = context.config.attributes.get("database_url") or Settings().database_url
    engine = build_engine(url)
    async with engine.connect() as connection:
        await connection.run_sync(run)
    await engine.dispose()


asyncio.run(main())
