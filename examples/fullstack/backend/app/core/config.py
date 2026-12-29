from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEMO_SECRET = "demo-only-secret-that-must-never-leave-localhost"


class Settings(BaseSettings):
    """Read from ``APP_*`` variables. Production is the default, so forgetting to
    set anything stops the app instead of starting it with the demo tools on."""

    # Without hide_input_in_errors, a failed start would print the secrets it was given.
    model_config = SettingsConfigDict(env_prefix="APP_", hide_input_in_errors=True)

    environment: Literal["production", "demo"] = "production"
    # Where users open the app. Email links, OAuth redirects, passkeys and the CSRF
    # origin check all depend on it matching the address bar.
    public_url: str = "http://localhost:8000"
    secret_key: SecretStr = SecretStr("")
    database_url: str = "sqlite+aiosqlite:///./demo.db"
    redis_url: str | None = None
    # How many reverse proxies stand in front. 0 ignores X-Forwarded-For.
    trusted_proxies: int = Field(default=0, ge=0)
    static_dir: str = "../frontend/dist"
    # How long after signing in someone may change how the account is reached
    # without typing their password again.
    reauth_max_age_seconds: int = Field(default=300, ge=0)

    google_client_id: str | None = None
    google_client_secret: SecretStr | None = None
    github_client_id: str | None = None
    github_client_secret: SecretStr | None = None

    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_starttls: bool = True
    mail_from: str = "Demo <noreply@example.com>"
    # Where a person reads the mail when something like Mailpit catches it.
    mail_ui_url: str | None = None

    @model_validator(mode="after")
    def _refuse_unsafe_setups(self) -> Self:
        self.public_url = self.public_url.rstrip("/")
        url = urlsplit(self.public_url)
        if self.demo:
            # The demo publishes its accounts and shows everyone's mail.
            if url.hostname != "localhost":
                raise ValueError("Demo mode only runs on http://localhost")
            if not self.secret_key.get_secret_value():
                self.secret_key = SecretStr(DEMO_SECRET)
            return self

        problems = []
        secret = self.secret_key.get_secret_value()
        if len(secret) < 32 or secret == DEMO_SECRET:
            problems.append("APP_SECRET_KEY must be a random value of at least 32 characters")
        if url.scheme != "https":
            problems.append("APP_PUBLIC_URL must start with https://")
        if not self.redis_url:
            problems.append("APP_REDIS_URL is required, so limits and sign-outs reach every worker")
        if not self.smtp_host:
            problems.append("APP_SMTP_HOST is required to send verification and reset emails")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def demo(self) -> bool:
        return self.environment == "demo"
