"""User-facing state in the rendered authentication forms and app cards."""

from html.parser import HTMLParser
from io import BytesIO
from urllib.parse import parse_qs, urlsplit

import pytest

from app.avatar_gateway import AvatarGatewayError
from app.extensions import db
from tests.conftest import create_user, csrf_from
from tests.test_accounts import login, oauth_client
from tests.test_avatars import image_bytes


class Controls(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.links = []
        self.inputs = {}
        self.feed(page.text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a":
            self.links.append(urlsplit(attrs["href"]))
        if tag == "input" and "name" in attrs:
            self.inputs[attrs["name"]] = attrs


@pytest.mark.parametrize("start", ["/register", "/login"])
def test_auth_links_keep_application_return_destination(client, start):
    destination = "/oauth/authorize?client_id=campus-wiki&state=a%2Bb&nonce=123"
    page = client.get(start, query_string={"next": destination})
    other = "/login" if start == "/register" else "/register"
    links = [link for link in Controls(page).links if link.path == other]
    assert links and all(parse_qs(link.query).get("next") == [destination] for link in links)


def test_retry_registration_keeps_edited_fields_not_passwords(client):
    url = "/register?invite=original-invitation"
    values = {
        "invite": "corrected-invitation", "email": "reader@example.test",
        "username": "reader", "display_name": 'A & "B"',
    }
    page = client.post(url, data={
        **values, "csrf_token": csrf_from(client.get(url)), "accept_terms": "yes",
        "password": "new-password-123", "confirm_password": "typo-password-123",
    })
    assert page.status_code == 400
    inputs = Controls(page).inputs
    assert {key: inputs[key].get("value") for key in values} == values
    assert "checked" in inputs["accept_terms"]
    assert "new-password-123" not in page.text and "typo-password-123" not in page.text


def test_retry_login_keeps_only_username(client, monkeypatch):
    monkeypatch.setattr("app.routes.verify_turnstile", lambda action: False)
    page = client.post("/login", data={
        "csrf_token": csrf_from(client.get("/login")), "username": "returning-user",
        "password": "not-echoed-123",
    })
    assert page.status_code == 400
    assert Controls(page).inputs["username"].get("value") == "returning-user"
    assert "not-echoed-123" not in page.text


def test_guest_home_does_not_claim_apps_are_unused(app, client):
    with app.app_context():
        db.session.add(oauth_client("todo"))
        db.session.commit()
        create_user()
    assert "尚未使用" not in client.get("/").text
    login(client)
    assert "尚未使用" in client.get("/").text


def test_account_shows_english_avatar_storage_error(app, client, monkeypatch):
    def unavailable(*args):
        raise AvatarGatewayError("offline")

    with app.app_context():
        create_user()
    login(client)
    monkeypatch.setattr("app.routes.store_avatar", unavailable)
    page = client.get("/account?lang=en")
    result = client.post("/account/avatar", follow_redirects=True, data={
        "csrf_token": csrf_from(page), "avatar": (BytesIO(image_bytes()), "avatar.png"),
    })
    assert "Avatar storage is temporarily unavailable. Please try again later." in result.text
