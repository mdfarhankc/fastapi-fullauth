from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth import models
from app.auth.schemas import UserCreate, UserRead
from app.core.config import Settings
from app.core.mail import Mail, Mailer
from fastapi_fullauth import AuthRateLimits, FullAuth, FullAuthConfig
from fastapi_fullauth.adapters import SQLAlchemyAdapter
from fastapi_fullauth.backends import CookieBackend
from fastapi_fullauth.flows import create_email_verification_token
from fastapi_fullauth.oauth.base import OAuthProvider

AUTH_PATH = "/api/v1/auth"
CSRF_COOKIE = "demo_csrf"


async def add_claims(user: UserRead) -> dict[str, Any]:
    """Extra data for the access token, readable by routes without a database query."""
    return {"display_name": user.display_name}


def build_fullauth(
    settings: Settings,
    sessions: async_sessionmaker[AsyncSession],
    mailer: Mailer,
    providers: list[OAuthProvider],
) -> FullAuth:
    config = FullAuthConfig(
        SECRET_KEY=settings.secret_key.get_secret_value(),
        BACKEND="redis" if settings.redis_url else "memory",
        REDIS_URL=settings.redis_url,
        TRUSTED_PROXY_HEADERS=["X-Forwarded-For"] if settings.trusted_proxies else [],
        TRUSTED_PROXY_COUNT=settings.trusted_proxies or 1,
        MFA_ISSUER="FullAuth",
        PASSKEY_RP_ID=urlsplit(settings.public_url).hostname,
        PASSKEY_RP_NAME="FullAuth",
        PASSKEY_ORIGINS=[settings.public_url],
        REAUTH_MAX_AGE_SECONDS=settings.reauth_max_age_seconds,
        # Clicking through every feature in a minute is normal in the demo only.
        AUTH_RATE_LIMITS=AuthRateLimits(login=20, register=20, password_reset=20, reauth=20)
        if settings.demo
        else AuthRateLimits(),
    )
    fullauth = FullAuth(
        config=config,
        adapter=SQLAlchemyAdapter(
            session_maker=sessions,
            user_model=models.User,
            refresh_token_model=models.RefreshToken,
            role_model=models.Role,
            user_role_model=models.UserRole,
            permission_model=models.Permission,
            role_permission_model=models.RolePermission,
            oauth_account_model=models.OAuthAccount,
            passkey_model=models.Passkey,
            mfa_model=models.MFA,
            user_schema=UserRead,
            create_user_schema=UserCreate,
        ),
        providers=providers,
        on_create_token_claims=add_claims,
        backends=[
            CookieBackend(
                config,
                name="demo_access",
                refresh_name="demo_refresh",
                # Only the auth routes ever need the refresh token.
                refresh_path=AUTH_PATH,
                # Safari refuses Secure cookies on http://localhost.
                secure=not settings.demo,
            )
        ],
    )
    _register_emails(fullauth, settings, mailer)
    return fullauth


def _register_emails(fullauth: FullAuth, settings: Settings, mailer: Mailer) -> None:
    # Tokens travel in the fragment, which browsers never send to a server, so
    # they stay out of access logs and Referer headers.
    async def send_verification(email: str, token: str) -> None:
        await mailer.send(
            Mail(
                to=email,
                subject="Verify your email address",
                text="Open this link to verify your email address. It works for 24 hours.",
                link=f"{settings.public_url}/verify-email#token={token}",
            )
        )

    async def send_reset(email: str, token: str) -> None:
        await mailer.send(
            Mail(
                to=email,
                subject="Choose a new password",
                text=(
                    "Open this link to choose a new password. It works for 15 minutes. "
                    "If you did not ask for it, ignore this email."
                ),
                link=f"{settings.public_url}/reset-password#token={token}",
            )
        )

    async def verify_new_user(user: UserRead) -> None:
        token = await create_email_verification_token(
            fullauth.adapter, fullauth.token_engine, user.id
        )
        if token:
            await send_verification(user.email, token)

    fullauth.hooks.on("send_verification_email", send_verification)
    fullauth.hooks.on("send_password_reset_email", send_reset)
    fullauth.hooks.on("after_register", verify_new_user)
