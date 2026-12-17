"""User-facing state in the rendered authentication forms and app cards."""

from html.parser import HTMLParser
from urllib.parse import urlsplit

from app.extensions import db
from tests.conftest import create_user, csrf_from
from tests.test_accounts import login, oauth_client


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
