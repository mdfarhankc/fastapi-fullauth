from alembic import command
from app.core.config import Settings
from app.demo.accounts import PASSWORD as DEMO_PASSWORD
from app.main import create_app
from fastapi.routing import iter_route_contexts

AUTH = "/api/v1/auth"
DEMO_EMAIL = "user@example.com"
NEW = {"email": "new@example.com", "password": "first-password", "display_name": "New"}


async def _latest_token(browser, subject: str) -> str:
    mail = (await browser.get("/api/v1/demo/inbox")).json()[0]
    assert subject in mail["subject"]
    return mail["link"].split("#token=")[1]


async def _login(browser, email: str, password: str) -> int:
    body = {"email": email, "password": password}
    return (await browser.post(f"{AUTH}/login", json=body)).status_code


def test_migrations_match_the_models(alembic_config):
    command.upgrade(alembic_config, "head")
    command.check(alembic_config)


async def test_sign_up_verify_and_reset(browser):
    assert (await browser.post(f"{AUTH}/register", json=NEW)).status_code == 202
    assert await _login(browser, NEW["email"], NEW["password"]) == 200
    assert (await browser.get(f"{AUTH}/me")).json()["is_verified"] is False

    token = await _latest_token(browser, "Verify")
    r = await browser.post(f"{AUTH}/verify-email/confirm", json={"token": token})
    assert r.status_code == 200
    me = (await browser.get(f"{AUTH}/me")).json()
    assert (me["is_verified"], me["display_name"]) == (True, "New")

    await browser.post(f"{AUTH}/password-reset/request", json={"email": NEW["email"]})
    token = await _latest_token(browser, "password")
    body = {"token": token, "new_password": "second-password"}
    assert (await browser.post(f"{AUTH}/password-reset/confirm", json=body)).status_code == 200
    assert (await browser.get(f"{AUTH}/me")).status_code == 401
    assert await _login(browser, NEW["email"], "second-password") == 200


async def test_one_device_can_sign_out_another(browser, new_browser):
    other = new_browser()
    await other.get("/api/v1/meta")
    assert await _login(browser, DEMO_EMAIL, DEMO_PASSWORD) == 200
    assert await _login(other, DEMO_EMAIL, DEMO_PASSWORD) == 200

    sessions = (await browser.get(f"{AUTH}/sessions")).json()
    [theirs] = [s for s in sessions if not s["current"]]
    assert (await browser.delete(f"{AUTH}/sessions/{theirs['family_id']}")).status_code == 204

    assert (await other.get(f"{AUTH}/me")).status_code == 401
    assert (await browser.get(f"{AUTH}/me")).status_code == 200


async def test_writers_edit_their_own_drafts_and_editors_edit_anything(new_browser):
    writer, editor = new_browser(), new_browser()
    for person, name in ((writer, "writer"), (editor, "editor")):
        await person.get("/api/v1/meta")
        assert await _login(person, f"{name}@example.com", DEMO_PASSWORD) == 200
    articles = "/api/v1/articles"
    text = {"title": "Plan", "body": "First version"}
    mine = f"{articles}/{(await writer.post(articles, json=text)).json()['id']}"
    theirs = f"{articles}/{(await editor.post(articles, json=text)).json()['id']}"
    changed = {"title": "Plan", "body": "Second version"}

    assert (await writer.put(mine, json=changed)).json()["body"] == "Second version"
    assert (await writer.put(theirs, json=changed)).status_code == 403
    assert (await editor.put(mine, json=changed)).status_code == 200

    assert (await editor.patch(mine, json={"published": True})).status_code == 200
    assert (await writer.put(mine, json=changed)).status_code == 403
    assert (await editor.put(mine, json=changed)).status_code == 200


async def test_tokens_stay_out_of_reach_of_scripts(browser):
    body = {"email": DEMO_EMAIL, "password": DEMO_PASSWORD}
    r = await browser.post(f"{AUTH}/login", json=body)
    cookies = {c.split("=")[0]: c for c in r.headers.get_list("set-cookie")}
    assert "HttpOnly" in cookies["demo_access"]
    assert "HttpOnly" in cookies["demo_refresh"]
    assert f"Path={AUTH}" in cookies["demo_refresh"]
    assert r.json()["refresh_token"] is None


async def test_requests_without_the_csrf_header_or_from_elsewhere_are_refused(browser):
    body = {"email": DEMO_EMAIL, "password": DEMO_PASSWORD}
    r = await browser.post(f"{AUTH}/login", json=body, headers={"X-CSRF-Token": ""})
    assert r.status_code == 403
    r = await browser.post(f"{AUTH}/login", json=body, headers={"Origin": "https://evil.test"})
    assert r.status_code == 403


async def test_client_routes_load_the_app_but_unknown_api_paths_do_not(browser):
    page = await browser.get("/reset-password", headers={"Accept": "text/html"})
    assert page.status_code == 200 and "<title>demo</title>" in page.text
    assert "default-src 'self'" in page.headers["content-security-policy"]
    assert (await browser.get("/api/v1/nope")).status_code == 404
    assert (await browser.get("/assets/nope.js")).status_code == 404


def _paths(app):
    return {context.path or "" for context in iter_route_contexts(app.routes)}


def test_production_has_no_demo_routes(settings):
    assert any("demo" in path for path in _paths(create_app(settings)))

    app = create_app(
        Settings(
            public_url="https://app.example.com",
            secret_key="x" * 32,
            redis_url="redis://redis",
            smtp_host="smtp.example.com",
            database_url="sqlite+aiosqlite://",
        )
    )
    assert not any("demo" in path or "docs" in path for path in _paths(app))
