"""The features that need more than one step, each through the real HTTP routes."""

from urllib.parse import parse_qs, urlsplit

import pyotp
import pytest
from app.demo.accounts import PASSWORD

AUTH = "/api/v1/auth"
ACCESS = "/api/v1/access"
ADMIN, EDITOR, USER = "admin@example.com", "editor@example.com", "user@example.com"


async def login(browser, email: str):
    r = await browser.post(f"{AUTH}/login", json={"email": email, "password": PASSWORD})
    assert r.status_code in (200, 202), r.text
    return r


async def oauth(browser, email: str, *, verified: bool = True, link: bool = False):
    """Go to the provider, approve, come back. Returns the callback response."""
    path = f"{AUTH}/oauth/demo" + ("/link" if link else "")
    redirect_uri = "http://localhost:8000/oauth/callback/demo"
    started = (await browser.get(f"{path}/authorize", params={"redirect_uri": redirect_uri})).json()
    query = parse_qs(urlsplit(started["authorization_url"]).query)
    body = {
        "email": email,
        "email_verified": verified,
        "state": query["state"][0],
        "redirect_uri": query["redirect_uri"][0],
    }
    approved = (await browser.post("/api/v1/demo/provider/approve", json=body)).json()
    back = parse_qs(urlsplit(approved["redirect_to"]).query)
    body = {"code": back["code"][0], "state": back["state"][0], "binding": started["binding"]}
    return await browser.post(f"{path}/callback", json=body)


@pytest.mark.parametrize(
    ("email", "allowed"),
    [
        (USER, {"signed-in", "verified"}),
        (EDITOR, {"signed-in", "verified", "editor", "publish"}),
        (ADMIN, {"signed-in", "verified", "editor", "publish", "superuser"}),
    ],
)
async def test_each_demo_account_reaches_what_its_role_allows(browser, email, allowed):
    await login(browser, email)
    for rule in ("signed-in", "verified", "editor", "publish", "superuser"):
        status = (await browser.get(f"{ACCESS}/{rule}")).status_code
        assert status == (200 if rule in allowed else 403), rule


async def test_granting_and_removing_a_role_takes_effect_at_once(browser, new_browser):
    user = new_browser()
    await user.get("/api/v1/meta")
    await login(user, USER)
    await login(browser, ADMIN)
    users = (await browser.get("/api/v1/admin/users")).json()
    [target] = [u for u in users if u["email"] == USER]

    body = {"user_id": target["id"], "role": "editor"}
    assert (await browser.post(f"{AUTH}/admin/assign-role", json=body)).status_code == 200
    assert (await user.get(f"{ACCESS}/publish")).status_code == 200
    assert (await user.get(f"{AUTH}/me")).json()["roles"] == ["editor"]

    assert (await browser.post(f"{AUTH}/admin/remove-role", json=body)).status_code == 200
    assert (await user.get(f"{ACCESS}/publish")).status_code == 403


async def test_a_disabled_account_is_signed_out_and_cannot_return(browser, new_browser):
    user = new_browser()
    await user.get("/api/v1/meta")
    await login(user, USER)
    await login(browser, ADMIN)
    users = {u["email"]: u for u in (await browser.get("/api/v1/admin/users")).json()}

    url = f"/api/v1/admin/users/{users[USER]['id']}"
    assert (await browser.patch(url, json={"is_active": False})).status_code == 204
    assert (await user.get(f"{AUTH}/me")).status_code == 401
    r = await user.post(f"{AUTH}/login", json={"email": USER, "password": PASSWORD})
    assert r.status_code == 401

    url = f"/api/v1/admin/users/{users[ADMIN]['id']}"
    assert (await browser.patch(url, json={"is_active": False})).status_code == 400


async def test_only_superusers_reach_the_admin_routes(browser):
    await login(browser, EDITOR)
    assert (await browser.get("/api/v1/admin/users")).status_code == 403
    assert (await browser.get("/api/v1/admin/roles")).status_code == 403


async def test_two_factor_sign_in_with_a_recovery_code(browser):
    await login(browser, USER)
    secret = (await browser.post(f"{AUTH}/mfa/enroll")).json()["secret"]
    r = await browser.post(f"{AUTH}/mfa/confirm", json={"code": pyotp.TOTP(secret).now()})
    recovery = r.json()["recovery_codes"][0]
    await browser.post(f"{AUTH}/logout")

    pending = await login(browser, USER)
    assert pending.status_code == 202
    assert (await browser.get(f"{AUTH}/me")).status_code == 401
    body = {"mfa_token": pending.json()["mfa_token"], "code": recovery}
    assert (await browser.post(f"{AUTH}/mfa/verify", json=body)).status_code == 200
    assert (await browser.get(f"{AUTH}/me")).status_code == 200


async def test_oauth_creates_links_and_unlinks(browser):
    assert (await oauth(browser, "fresh@example.com")).status_code == 200
    assert (await browser.get(f"{AUTH}/me")).json()["is_verified"] is True
    await browser.post(f"{AUTH}/logout")

    await login(browser, USER)
    assert (await oauth(browser, "work@example.com", link=True)).status_code == 200
    linked = (await browser.get(f"{AUTH}/oauth/accounts")).json()
    assert [a["provider_email"] for a in linked] == ["work@example.com"]
    assert (await browser.delete(f"{AUTH}/oauth/accounts/demo")).status_code == 204


async def test_an_unverified_provider_email_cannot_take_an_account(browser):
    assert (await oauth(browser, USER, verified=False)).status_code == 400


async def test_passkeys_are_offered_for_this_site(browser):
    await login(browser, USER)
    options = (await browser.post(f"{AUTH}/passkeys/register/begin")).json()
    assert options["rp"]["id"] == "localhost"


async def test_custom_claims_are_in_the_token(browser):
    await login(browser, EDITOR)
    claims = (await browser.get(f"{ACCESS}/token")).json()
    assert claims["extra"] == {"display_name": "Eli Editor"}
    assert claims["roles"] == ["editor"]
