import secrets
from typing import Any
from urllib.parse import urlencode

from fastapi_fullauth.exceptions import OAuthProviderError
from fastapi_fullauth.oauth.base import OAuthProvider
from fastapi_fullauth.types import OAuthUserInfo


class DemoProvider(OAuthProvider):
    """Stands in for Google or GitHub. Its sign-in page lets you be anyone, which
    is why it exists in demo mode only."""

    name = "demo"

    def __init__(self, public_url: str, redirect_uris: list[str]) -> None:
        super().__init__("demo", "demo", redirect_uris)
        self._public_url = public_url
        self._codes: dict[str, OAuthUserInfo] = {}

    @property
    def default_scopes(self) -> list[str]:
        return ["email"]

    def get_authorization_url(
        self, state: str, redirect_uri: str, code_challenge: str | None = None
    ) -> str:
        query = urlencode({"state": state, "redirect_uri": redirect_uri})
        return f"{self._public_url}/demo-provider?{query}"

    def approve(self, email: str, email_verified: bool, state: str, redirect_uri: str) -> str:
        """What a real provider does once the user agrees: send them back with a code."""
        if redirect_uri not in self.redirect_uris:
            raise ValueError("Unknown redirect URI")
        code = secrets.token_urlsafe(16)
        self._codes[code] = OAuthUserInfo(
            provider=self.name,
            provider_user_id=email.lower(),
            email=email,
            email_verified=email_verified,
        )
        return f"{redirect_uri}?{urlencode({'code': code, 'state': state})}"

    async def exchange_code(
        self, code: str, redirect_uri: str, code_verifier: str | None = None
    ) -> dict[str, Any]:
        if code not in self._codes:
            raise OAuthProviderError("Unknown code")
        return {"access_token": code}

    async def get_user_info(self, tokens: dict[str, Any]) -> OAuthUserInfo:
        return self._codes.pop(tokens["access_token"])
