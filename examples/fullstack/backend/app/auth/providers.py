from app.core.config import Settings
from app.demo.provider import DemoProvider
from fastapi_fullauth.oauth import GitHubOAuthProvider, GoogleOAuthProvider
from fastapi_fullauth.oauth.base import OAuthProvider


def build_providers(settings: Settings) -> list[OAuthProvider]:
    """Google and GitHub appear once their keys are set. The demo adds a local
    stand-in, so the whole flow can be tried without registering an app."""

    def callback(name: str) -> list[str]:
        return [f"{settings.public_url}/oauth/callback/{name}"]

    providers: list[OAuthProvider] = []
    if settings.google_client_id and settings.google_client_secret:
        secret = settings.google_client_secret.get_secret_value()
        providers.append(GoogleOAuthProvider(settings.google_client_id, secret, callback("google")))
    if settings.github_client_id and settings.github_client_secret:
        secret = settings.github_client_secret.get_secret_value()
        providers.append(GitHubOAuthProvider(settings.github_client_id, secret, callback("github")))
    if settings.demo:
        providers.append(DemoProvider(settings.public_url, callback("demo")))
    return providers
