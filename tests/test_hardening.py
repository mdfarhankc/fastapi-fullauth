"""Gaps between features: each part held on its own, and the seam did not.

A rate limit nobody created, a route that checked a password without metering
it, a credential added without proof of presence, an account taken over by
whoever registered its address first.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

import pyotp
import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from starlette.requests import Request

from fastapi_fullauth import FullAuth, FullAuthConfig, exceptions
from fastapi_fullauth.config import AuthRateLimits
from fastapi_fullauth.dependencies import current_token_payload
from fastapi_fullauth.flows.oauth import issue_oauth_tokens, link_or_create_user
from fastapi_fullauth.oauth.base import OAuthProvider
from fastapi_fullauth.protection.ratelimit import AUTH_RATE_LIMIT_ROUTES
from fastapi_fullauth.types import MFACredential, OAuthAccount, OAuthUserInfo, PasskeyCredential
from fastapi_fullauth.utils import get_client_ip

SECRET = "test-secret-key-that-is-long-enough-32b"
PASSWORD = "securepass123"
API = "/api/v1/auth"
EMAIL = "owner@test.com"
REDIRECT = "http://localhost/callback"


class _Provider(OAuthProvider):
    name = "google"

    def __init__(self) -> None:
        super().__init__("id", "secret", [REDIRECT])

    @property
    def default_scopes(self) -> list[str]:
        return ["email"]

    def get_authorization_url(self, state, redirect_uri, code_challenge=None) -> str:
        return f"https://provider.test/auth?state={state}"

    async def exchange_code(self, code, redirect_uri, code_verifier=None) -> dict:
        raise NotImplementedError

    async def get_user_info(self, tokens) -> OAuthUserInfo:
        raise NotImplementedError


def _config(**overrides) -> FullAuthConfig:
    return FullAuthConfig(
        SECRET_KEY=SECRET,
        PREVENT_REGISTRATION_ENUMERATION=False,
        PREVENT_LOGIN_TIMING_ATTACKS=False,
        **{
            "MFA_ISSUER": "Acme",
            "PASSKEY_RP_ID": "localhost",
            "PASSKEY_ORIGINS": ["http://localhost"],
            **overrides,
        },
    )


def _build(adapter, **overrides):
    app = FastAPI()
    fullauth = FullAuth(config=_config(**overrides), adapter=adapter, providers=[_Provider()])
    fullauth.init_app(app)
    return app, fullauth


def _client(app) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _sign_in(client, email: str = EMAIL) -> dict:
    body = {"email": email, "password": PASSWORD}
    await client.post(f"{API}/register", json=body)
    return (await client.post(f"{API}/login", json=body)).json()


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _stale(fullauth, tokens) -> dict[str, str]:
    """The same session, with its credentials last checked two days ago."""
    payload = await fullauth.token_engine.decode_token(tokens["access_token"])
    return _bearer(
        fullauth.token_engine.create_access_token(
            user_id=payload.sub,
            family_id=payload.family_id,
            auth_time=datetime.now(timezone.utc) - timedelta(days=2),
        )
    )


# ── Rejections keep nothing ──────────────────────────────────────────


@pytest.mark.asyncio
async def test_rejected_requests_leave_nothing_behind(adapter):
    """Raising a shared exception extends its traceback, so every rejected
    request stayed in memory with the token it carried."""
    app, _ = _build(adapter)
    async with _client(app) as client:
        for _ in range(5):
            r = await client.get(f"{API}/me", headers=_bearer("nonsense"))
            assert r.status_code == 401
            assert r.headers["WWW-Authenticate"] == "Bearer"

    assert exceptions.CREDENTIALS_EXCEPTION.__traceback__ is None


# ── Rate limits ──────────────────────────────────────────────────────


def test_every_configured_cap_has_a_route():
    assert set(AUTH_RATE_LIMIT_ROUTES.values()) == set(vars(AuthRateLimits()))


@pytest.mark.asyncio
async def test_an_unknown_rate_limit_route_is_an_error(adapter):
    _, fullauth = _build(adapter)
    with pytest.raises(ValueError, match="Unknown auth rate limit route"):
        await fullauth.check_auth_rate_limit("typo", "203.0.113.1")


@pytest.mark.asyncio
async def test_mfa_codes_are_rate_limited(adapter):
    app, _ = _build(adapter, LOCKOUT_ENABLED=False)
    async with _client(app) as client:
        bad = {"mfa_token": "nonsense", "code": "000000"}
        codes = [(await client.post(f"{API}/mfa/verify", json=bad)).status_code for _ in range(7)]
    assert codes == [401] * 5 + [429] * 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "path"),
    [("POST", "/mfa/enroll"), ("DELETE", "/mfa"), ("POST", "/passkeys/register/begin")],
)
async def test_password_checks_on_account_routes_are_rate_limited(adapter, method, path):
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        headers = await _stale(fullauth, await _sign_in(client))
        codes = [
            (
                await client.request(
                    method, API + path, headers=headers, json={"current_password": "wrong"}
                )
            ).status_code
            for _ in range(7)
        ]
    assert codes == [403] * 5 + [429] * 2


@pytest.mark.parametrize(
    ("lines", "hops", "expected"),
    [
        (["6.6.6.6", "203.0.113.9"], 1, "203.0.113.9"),
        (["6.6.6.6, 203.0.113.9"], 1, "203.0.113.9"),
        (["6.6.6.6", "203.0.113.9", "10.0.0.2"], 2, "203.0.113.9"),
    ],
)
def test_client_ip_reads_every_forwarded_line(lines, hops, expected):
    """HAProxy appends its own header line rather than extending the client's."""
    request = Request(
        {
            "type": "http",
            "headers": [(b"x-forwarded-for", line.encode()) for line in lines],
            "client": ("10.0.0.1", 1),
        }
    )
    assert get_client_ip(request, ["X-Forwarded-For"], hops) == expected


# ── Adding a way in needs proof of presence ──────────────────────────


@pytest.mark.asyncio
async def test_adding_a_passkey_needs_recent_authentication(adapter):
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        tokens = await _sign_in(client)
        stale = await _stale(fullauth, tokens)
        url = f"{API}/passkeys/register/begin"

        assert (await client.post(url, headers=stale)).status_code == 403
        assert (await client.post(url, headers=_bearer(tokens["access_token"]))).status_code == 200
        r = await client.post(url, headers=stale, json={"current_password": PASSWORD})
        assert r.status_code == 200


@pytest.mark.asyncio
async def test_a_passkey_challenge_belongs_to_the_user_who_began(adapter):
    """Otherwise a stolen session could finish a registration the attacker began
    on their own account, where presence is easy to prove."""
    app, _ = _build(adapter)
    async with _client(app) as client:
        victim = _bearer((await _sign_in(client))["access_token"])
        attacker = _bearer((await _sign_in(client, "attacker@test.com"))["access_token"])
        begun = await client.post(f"{API}/passkeys/register/begin", headers=attacker)

        with patch("webauthn.verify_registration_response") as verify:
            r = await client.post(
                f"{API}/passkeys/register/complete",
                headers=victim,
                json={"challenge_key": begun.json()["challenge_key"], "credential": {}},
            )
    assert r.status_code == 400
    verify.assert_not_called()


@pytest.mark.asyncio
async def test_linking_a_provider_needs_recent_authentication(adapter):
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        tokens = await _sign_in(client)
        stale = await _stale(fullauth, tokens)
        url = f"{API}/oauth/google/link/authorize"
        params = {"redirect_uri": REDIRECT}

        r = await client.get(url, params=params, headers=stale)
        assert r.status_code == 403
        r = await client.get(url, params=params, headers=_bearer(tokens["access_token"]))
        assert r.status_code == 200

        for password, expected in (("wrong", 403), (PASSWORD, 200)):
            body = {"redirect_uri": REDIRECT, "current_password": password}
            r = await client.post(url, json=body, headers=stale)
            assert r.status_code == expected


# ── Linking by email to an account nobody verified ───────────────────


def _google(email: str = EMAIL) -> OAuthUserInfo:
    return OAuthUserInfo(
        provider="google", provider_user_id="g-owner", email=email, email_verified=True
    )


@pytest.mark.asyncio
async def test_linking_evicts_whoever_registered_the_address_first(adapter):
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        planted = await _sign_in(client)
        payload = await fullauth.token_engine.decode_token(planted["access_token"])
        user_id = adapter.parse_user_id(payload.sub)
        await adapter.store_passkey(
            PasskeyCredential(
                id=uuid4(), user_id=user_id, credential_id="planted", public_key="k", device_name=""
            )
        )
        await adapter.store_mfa(MFACredential(user_id=user_id, secret="S"))
        await adapter.confirm_mfa(user_id, [])
        # Same provider on purpose: it must not block the owner's own identity.
        await adapter.create_oauth_account(
            OAuthAccount(provider="google", provider_user_id="g-attacker", user_id=user_id)
        )

        user, created = await link_or_create_user(
            adapter, _google(), {}, token_engine=fullauth.token_engine
        )
        assert (user.id, created, user.is_verified) == (user_id, False, True)

        r = await client.post(f"{API}/login", json={"email": EMAIL, "password": PASSWORD})
        assert r.status_code == 401
        r = await client.post(f"{API}/refresh", json={"refresh_token": planted["refresh_token"]})
        assert r.status_code == 401
        r = await client.get(f"{API}/me", headers=_bearer(planted["access_token"]))
        assert r.status_code == 401

    assert (await adapter.get_user_by_id(user_id)).is_verified
    assert await adapter.get_user_passkeys(user_id) == []
    assert await adapter.get_mfa(user_id) is None
    linked = await adapter.get_user_oauth_accounts(user_id)
    assert [a.provider_user_id for a in linked] == ["g-owner"]


@pytest.mark.asyncio
async def test_linking_a_verified_account_keeps_its_credentials(adapter):
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        tokens = await _sign_in(client)
        payload = await fullauth.token_engine.decode_token(tokens["access_token"])
        await adapter.set_user_verified(adapter.parse_user_id(payload.sub))

        await link_or_create_user(adapter, _google(), {}, token_engine=fullauth.token_engine)

        r = await client.post(f"{API}/login", json={"email": EMAIL, "password": PASSWORD})
        assert r.status_code == 200
        r = await client.get(f"{API}/me", headers=_bearer(tokens["access_token"]))
        assert r.status_code == 200


@pytest.mark.asyncio
async def test_clear_password_covers_an_adapter_update_user_cannot_reach(adapter):
    """A custom adapter may keep the hash apart from the fields update_user writes."""
    app, fullauth = _build(adapter)
    async with _client(app) as client:
        payload = await fullauth.token_engine.decode_token((await _sign_in(client))["access_token"])
        user_id = adapter.parse_user_id(payload.sub)
        with patch.object(type(adapter), "update_user"):
            await adapter.clear_password(user_id)
        r = await client.post(f"{API}/login", json={"email": EMAIL, "password": PASSWORD})
        assert r.status_code == 401


# ── The rest ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_deleting_an_account_revokes_its_access_tokens(adapter):
    app, _ = _build(adapter)

    @app.get("/claims")
    async def claims(payload=Depends(current_token_payload)):
        return payload.sub

    async with _client(app) as client:
        headers = _bearer((await _sign_in(client))["access_token"])
        assert (await client.get("/claims", headers=headers)).status_code == 200
        assert (await client.delete(f"{API}/me", headers=headers)).status_code == 204
        assert (await client.get("/claims", headers=headers)).status_code == 401


def test_leaving_out_the_mfa_router_while_it_is_enabled_is_an_error(adapter):
    fullauth = FullAuth(config=_config(), adapter=adapter)
    with pytest.raises(ValueError, match="'mfa' is not in include_routers"):
        fullauth.init_app(FastAPI(), include_routers=["auth", "profile"])

    off = FullAuth(config=_config(MFA_ENABLED=False), adapter=adapter)
    off.init_app(FastAPI(), include_routers=["auth", "profile"])


@pytest.mark.asyncio
async def test_bind_without_the_mfa_router_says_so(adapter, caplog):
    app, _ = _build(adapter)
    async with _client(app) as client:
        headers = _bearer((await _sign_in(client))["access_token"])
        secret = (await client.post(f"{API}/mfa/enroll", headers=headers)).json()["secret"]
        code = pyotp.TOTP(secret).now()
        r = await client.post(f"{API}/mfa/confirm", headers=headers, json={"code": code})
        assert r.status_code == 200

    bare = FastAPI()
    fullauth = FullAuth(config=_config(), adapter=adapter)
    fullauth.bind(bare)
    bare.include_router(fullauth.auth_router, prefix=API)
    async with _client(bare) as client:
        r = await client.post(f"{API}/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 202
    assert "mfa_router was never mounted" in caplog.text


@pytest.mark.asyncio
async def test_custom_claims_are_on_the_first_oauth_token(adapter):
    async def claims(user):
        return {"tenant_id": "acme"}

    fullauth = FullAuth(config=_config(), adapter=adapter, on_create_token_claims=claims)
    user, _ = await link_or_create_user(adapter, _google(), {})
    tokens = await issue_oauth_tokens(
        adapter, fullauth.token_engine, user, extra_claims_provider=fullauth.get_custom_claims
    )
    payload = await fullauth.token_engine.decode_token(tokens.access_token)
    assert payload.extra["tenant_id"] == "acme"
