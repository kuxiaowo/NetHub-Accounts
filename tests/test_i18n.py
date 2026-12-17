from __future__ import annotations

import re
from datetime import timedelta
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlsplit

import pytest

from app.extensions import db
from app.models import utc_now
from tests.conftest import create_user, csrf_from
from tests.test_accounts import login


class LanguageLink(HTMLParser):
    url = ""

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "a" and "language-toggle" in values.get("class", ""):
            self.url = values["href"]


@pytest.mark.parametrize("admin", [False, True])
def test_english_account_menu_groups_actions_by_role(app, client, admin):
    assert '<details class="nav-account">' not in client.get("/").text
    with app.app_context():
        create_user(admin=admin)
    assert login(client).status_code == 302
    page = client.get("/account?lang=en")
    header = page.text.partition("</header>")[0]
    toolbar, menu = header.split('<details class="nav-account">')
    assert 'action="/logout"' not in toolbar and 'href="/admin"' not in toolbar
    assert 'href="/account"' in menu and 'action="/logout"' in menu
    assert "Profile" in menu and "Sign out" in menu
    assert ("Account management" in menu) == admin
    assert f'name="csrf_token" value="{csrf_from(page)}"' in menu
    assert ('href="/admin"' in menu) == admin


def test_home_always_serves_the_current_ui_in_both_languages(client):
    for language in ["zh", "en"]:
        page = client.get("/", query_string={"lang": language})
        sheets = re.findall(r'<link rel="stylesheet"[^>]*>', page.text)
        for filename in ("home.css", "refresh.css"):
            sheet, = (tag for tag in sheets if f'/static/{filename}?' in tag)
            assert 'media=' not in sheet
            assert page.text.index(sheet) < page.text.index('<script blocking="render"')
        assert "/static/brand/favicon.svg" in page.text
        assert "data-layout-" not in page.text and "home-classic.css" not in page.text
        assert 'role="switch"' in page.text


def test_language_persists_without_rewriting_oauth_parameters(client):
    destination = "/oauth/authorize?client_id=wiki&state=a%2Bb&redirect_uri=https%3A%2F%2Fwiki.test"
    response = client.get("/login", query_string={"next": destination, "lang": "en"})
    assert response.status_code == 200
    assert '<html lang="en">' in response.text
    assert "Sign in to NetHub" in response.text
    assert 'data-language="en"' in response.text
    assert response.headers["Content-Language"] == "en"
    parser = LanguageLink()
    parser.feed(response.text)
    assert parse_qs(urlsplit(parser.url).query)["next"] == [destination]
    assert parse_qs(urlsplit(parser.url).query)["lang"] == ["zh"]
    assert '<html lang="en">' in client.get("/login").text
    assert '<html lang="zh-CN">' in client.get("/login?lang=zh").text


def test_english_login_error_and_csrf_are_preserved(client):
    page = client.get("/login?lang=en")
    response = client.post(
        "/login",
        data={"csrf_token": csrf_from(page), "username": "missing", "password": "incorrect"},
    )
    assert "Incorrect username or password." in response.text
    assert "用户名或密码错误" not in response.text
    response = client.post("/login", data={"username": "missing", "password": "incorrect"})
    assert response.status_code == 400
    assert "Your form expired" in response.text
    assert response.headers["X-Frame-Options"] == "DENY"


def test_english_account_does_not_translate_user_content(app, client):
    with app.app_context():
        user = create_user()
        user.nickname = "登录"
        user.email = "alice@example.test"
        db.session.commit()
    assert login(client).status_code == 302
    page = client.get("/account?lang=en")
    assert page.status_code == 200
    assert '<bdi>登录</bdi>' in page.text and 'value="登录"' in page.text
    assert "New nickname" in page.text and ">Confirm</button>" in page.text
    assert "Email verification" in page.text and "invitations" not in page.text
    assert 'name="csrf_token"' in page.text


def test_email_failure_is_english_without_changing_limits(app, client):
    with app.app_context():
        user = create_user()
        user.email = "alice@example.test"
        user.email_verified_at = user.first_email_verified_at = utc_now() - timedelta(days=5)
        db.session.commit()
    login(client)
    page = client.get("/account?lang=en")
    response = client.post(
        "/account/email",
        data={"csrf_token": csrf_from(page), "email": "invalid"},
        follow_redirects=True,
    )
    email_panel = response.text.split('<section id="email"', 1)[1].split("</section>", 1)[0]
    assert 'role="alert"' in email_panel and "Enter a valid email address." in email_panel


def test_invalid_language_uses_safe_default(client):
    response = client.get("/login?lang=%3Cscript%3E")
    assert '<html lang="zh-CN">' in response.text
    assert "nethub-language=" not in response.headers.get("Set-Cookie", "")
