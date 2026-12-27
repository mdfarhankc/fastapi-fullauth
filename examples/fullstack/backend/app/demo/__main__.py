"""Run the demo without Docker: ``uv run python -m app.demo``."""

import os

import uvicorn
from alembic import command
from alembic.config import Config


def main() -> None:
    os.environ["APP_ENVIRONMENT"] = "demo"
    command.upgrade(Config("alembic.ini"), "head")
    # Loopback only: the demo shows everyone's mail to anyone who can reach it.
    uvicorn.run(
        "app.main:create_app", factory=True, host="127.0.0.1", port=int(os.getenv("PORT", "8000"))
    )


if __name__ == "__main__":
    main()
