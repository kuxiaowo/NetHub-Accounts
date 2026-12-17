from __future__ import annotations

from datetime import timedelta
from html import unescape
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import event, select

from app.extensions import db
from app.models import (
    AppMembership,
    AuditLog,
    BackchannelJob,
    LoginAlias,
    OAuth2Client,
    User,
    WebSession,
    utc_now,
)
from app.security import PASSWORD_HASH
from tests.conftest import client_secret_hash, create_user, csrf_from


def register(client, username="Alice", password="password-123"):
    from app.governance import create_invitation

    with client.application.app_context():
        inviter = create_user("inviter-" + __import__("secrets").token_hex(6))
        inviter.email = inviter.username + "@example.test"
        inviter.email_verified_at = utc_now() - timedelta(days=4)
        inviter.first_email_verified_at = inviter.email_verified_at
        db.session.commit()
        _, invitation = create_invitation(inviter.id)
    page = client.get("/register")
    return client.post(
        "/register",
        data={
            "csrf_token": csrf_from(page),
            "username": username,
            "display_name": "Alice Example",
            "email": __import__("secrets").token_hex(8) + "@example.test",
            "invite": invitation,
            "password": password,
            "confirm_password": password,
            "accept_terms": "yes",
        },
    )


def login(client, username="alice", password="password-123", next_url="/"):
    page = client.get("/login", query_string={"next": next_url})
    return client.post(
        "/login",
        data={
            "csrf_token": csrf_from(page),
            "username": username,
            "password": password,
            "next": next_url,
        },
    )


def oauth_client(client_id: str) -> OAuth2Client:
    item = OAuth2Client(
        client_id=client_id,
        client_secret=client_secret_hash(f"{client_id}-client-secret"),
        client_id_issued_at=1,
        client_secret_expires_at=0,
        launch_uri=f"https://{client_id}.test/",
        backchannel_logout_uri=f"https://{client_id}.test/auth/backchannel-logout",
        is_active=True,
    )
    item.set_client_metadata(
        {
            "client_name": client_id,
            "redirect_uris": [f"https://{client_id}.test/auth/callback"],
            "scope": "openid profile",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_basic",
        }
    )
    return item


def test_registration_normalizes_username_and_uses_argon2(app, client):
    response = register(client, "Ａlice")
    assert response.status_code == 302
    with app.app_context():
        user = db.session.scalar(select(User).where(User.username_key == "alice"))
        assert user.username == "Alice"
        assert user.username_key == "alice"
        assert PASSWORD_HASH.verify("password-123", user.password_hash)
        assert db.session.scalar(select(AuditLog).where(AuditLog.action == "auth.register"))


def test_health(client):
    assert client.get("/health").get_json() == {"status": "ok"}


def test_home_uses_named_app_previews(app, client):
    with app.app_context():
        db.session.add_all(
            [
                oauth_client("cas"),
                oauth_client("campus-wiki"),
                oauth_client("techx"),
                oauth_client("todo"),
            ]
        )
        db.session.commit()

    response = client.get("/")

    assert response.status_code == 200
    assert "TechX心情晴雨表" in response.text
    assert "Codex笔记中心" in response.text
    assert response.text.count('class="app-preview"') == 4
    assert "previews/todolist.webp" in response.text
    assert "previews/mood-meter-redacted.png" in response.text
    assert "previews/campus-wiki.webp" in response.text
    assert "previews/codex-notes-redacted.png" in response.text
    assert "Compesistant" not in response.text
    assert response.text.find(">TodoList<") < response.text.find(">TechX")
    assert response.text.find(">TechX") < response.text.find(">Campus Wiki<")
    assert response.text.find(">Campus Wiki<") < response.text.find(">Codex")


def test_registration_is_case_insensitive(app, client):
    assert register(client, "Alice").status_code == 302
    other = app.test_client()
    response = register(other, "alice")
    assert response.status_code == 409


def test_registration_rate_limit_is_persistent_per_ip(app, client):
    app.config["REGISTER_LIMIT_PER_DAY"] = 1
    assert register(client, "Alice").status_code == 302
    second_browser = app.test_client()
    assert register(second_browser, "Bob").status_code == 429


def test_registration_can_be_disabled(app, client):
    app.config["REGISTRATION_ENABLED"] = False
    assert client.get("/register").status_code == 403


def test_signed_in_registration_resumes_local_destination(app, client):
    with app.app_context():
        create_user()
    assert login(client).status_code == 302
    destination = "/oauth/authorize?client_id=wiki&state=one%2Btwo&nonce=123"
    for target, expected in [(None, "/account"), ("https://other.test/", "/account"),
                             (destination, destination)]:
        response = client.get("/register", query_string={"next": target} if target else {})
        assert response.status_code == 302
        assert response.location == expected


def test_login_rejects_external_next_url(app, client):
    with app.app_context():
        create_user()
    response = login(client, next_url="https://evil.example/")
    assert response.status_code == 302
    assert response.location.endswith("/")


def test_admin_reset_forces_password_change_and_revokes_sessions(app, client):
    with app.app_context():
        admin = create_user("admin", admin=True)
        target = create_user("target")
        admin_id = admin.id
        target_id = target.id
    assert login(client, "admin").status_code == 302
    page = client.get("/admin")
    response = client.post(
        f"/admin/users/{target_id}/reset-password",
        data={"csrf_token": csrf_from(page), "temporary_password": "temporary-123"},
    )
    assert response.status_code == 302
    target_client = app.test_client()
    response = login(target_client, "target", "temporary-123", "/oauth/authorize")
    assert response.status_code == 302
    assert response.location.startswith("/account")
    with app.app_context():
        target = db.session.get(User, target_id)
        assert target.must_change_password is True
        assert db.session.scalars(select(WebSession).where(WebSession.user_id == admin_id)).all()

    account_page = target_client.get("/account")
    changed = target_client.post(
        "/account",
        data={
            "csrf_token": csrf_from(account_page),
            "action": "password",
            "current_password": "temporary-123",
            "new_password": "new-password-456",
            "confirm_password": "new-password-456",
        },
    )
    assert changed.status_code == 302
    with app.app_context():
        assert db.session.get(User, target_id).must_change_password is False
    fresh_browser = app.test_client()
    assert login(fresh_browser, "target", "temporary-123").status_code == 401
    assert login(fresh_browser, "target", "new-password-456").status_code == 302


def test_admin_can_merge_accounts_and_preserve_memberships(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        source = create_user("old-name", "source-password")
        target = create_user("new-name", "target-password")
        source_id = source.id
        target_id = target.id
        now = utc_now()
        db.session.add_all(
            [
                oauth_client("todo"),
                oauth_client("techx"),
                AppMembership(
                    user_id=source.id,
                    client_id="todo",
                    first_authorized_at=now - timedelta(days=10),
                    last_authorized_at=now - timedelta(days=1),
                ),
                AppMembership(
                    user_id=target.id,
                    client_id="todo",
                    first_authorized_at=now - timedelta(days=5),
                    last_authorized_at=now,
                ),
                AppMembership(user_id=source.id, client_id="techx"),
            ]
        )
        db.session.commit()

    assert login(client, "admin").status_code == 302
    page = client.get("/admin")
    response = client.post(
        "/admin/users/merge",
        data={
            "csrf_token": csrf_from(page),
            "source_user_id": source_id,
            "target_user_id": target_id,
        },
    )
    assert response.status_code == 302
    with app.app_context():
        source = db.session.get(User, source_id)
        assert source.is_active is False
        assert source.merged_into_user_id == target_id
        alias = db.session.scalar(select(LoginAlias).where(LoginAlias.alias_key == "old-name"))
        assert alias.user_id == target_id
        memberships = db.session.scalars(
            select(AppMembership).where(AppMembership.user_id == target_id)
        ).all()
        assert {item.client_id for item in memberships} == {"todo", "techx"}
        todo = next(item for item in memberships if item.client_id == "todo")
        assert todo.first_authorized_at == now - timedelta(days=10)
        assert todo.last_authorized_at == now
        jobs = db.session.scalars(
            select(BackchannelJob).where(BackchannelJob.user_id == source_id)
        ).all()
        assert {job.client_id for job in jobs} == {"todo", "techx"}
        assert all(job.reason == "account_merged" for job in jobs)
        assert db.session.scalar(select(AuditLog).where(AuditLog.action == "admin.users_merged"))

    merged_browser = app.test_client()
    assert login(merged_browser, "old-name", "source-password").status_code == 401
    assert login(merged_browser, "old-name", "target-password").status_code == 302


def test_admin_can_ban_restore_and_legacy_creation_is_closed(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        managed_id = create_user("managed-user", "temporary-123").id
    assert login(client, "admin").status_code == 302
    assert client.post("/admin/users/create").status_code == 404
    assert client.post(f"/admin/users/{managed_id}/toggle").status_code == 404
    for action, active in [("ban", False), ("unban", True)]:
        page = client.get("/admin")
        response = client.post(f"/admin/users/{managed_id}/restriction", data={
            "csrf_token": csrf_from(page), "action": action, "reason": "测试处理", "days": "0",
        })
        assert response.status_code == 302
        with app.app_context():
            assert db.session.get(User, managed_id).is_active is active
        expected = 302 if active else 401
        assert login(app.test_client(), "managed-user", "temporary-123").status_code == expected


def test_admin_users_are_paginated_and_memberships_are_batch_loaded(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        users = []
        for index in range(1, 106):
            user = User(
                username=f"user-{index:03d}",
                username_key=f"user-{index:03d}",
                display_name=f"User {index:03d}",
                is_active=True,
            )
            db.session.add(user)
            users.append(user)
        db.session.flush()
        db.session.add(oauth_client("todo"))
        db.session.add_all(
            [
                AppMembership(user_id=users[50].id, client_id="todo"),
                AppMembership(user_id=users[100].id, client_id="todo"),
            ]
        )
        db.session.commit()
        engine = db.engine

    assert login(client, "admin").status_code == 302
    statements = []

    def capture_statement(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", capture_statement)
    try:
        first = client.get("/admin")
        second = client.get("/admin?page=2")
        capped = client.get("/admin?per_page=999")
    finally:
        event.remove(engine, "before_cursor_execute", capture_statement)

    assert first.status_code == second.status_code == capped.status_code == 200
    assert "User 049" in first.text
    assert "User 050" not in first.text
    assert "User 050" in second.text
    assert "User 100" not in second.text
    assert "User 099" in capped.text
    assert "User 100" not in capped.text
    membership_queries = [sql for sql in statements if "user_app_memberships" in sql]
    user_page_queries = [
        sql for sql in statements if "FROM users" in sql and "ORDER BY users.id" in sql
    ]
    assert len(membership_queries) == 3
    assert all(" IN (" in sql for sql in membership_queries)
    assert len(user_page_queries) == 3
    assert all(" LIMIT " in sql and " OFFSET " in sql for sql in user_page_queries)


def test_user_search_and_password_edit_keep_the_selected_page(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        first = create_user("demo_one")
        first.display_name = "测试成员甲"
        second = create_user("demo_two")
        second.display_name = "测试成员乙"
        second.email = "person%_two@example.test"
        db.session.commit()
        user_id = second.id
    login(client, "admin")
    for term in ["PERSON%_", "%", "_two", str(user_id), "成员乙"]:
        html = client.get("/admin", query_string={"q": term}).text
        assert "测试成员乙" in html and "测试成员甲" not in html
    assert "没有找到匹配的用户。" in client.get("/admin?q=absent").text
    params = {"q": "DEMO", "page": 2, "per_page": 1}
    html = unescape(client.get("/admin", query_string=params).text)
    assert "找到 2 个用户" in html and "测试成员乙" in html and "测试成员甲" not in html
    assert 'name="temporary_password"' not in html
    edit_url = html.split(f'href="/admin/users/{user_id}/edit', 1)[1].split('"', 1)[0]
    edit_url = f"/admin/users/{user_id}/edit" + edit_url
    edit = client.get(edit_url)
    assert "测试成员乙" in edit.text and 'name="temporary_password"' in edit.text
    invalid = client.post(
        edit_url, data={"csrf_token": csrf_from(edit), "temporary_password": "short"}
    )
    assert invalid.status_code == 400 and 'type="password"' in invalid.text
    saved = client.post(
        edit_url, data={"csrf_token": csrf_from(edit), "temporary_password": "temporary-456"}
    )
    dest = urlsplit(saved.location)
    assert dest.path == "/admin" and dest.fragment == "users"
    assert parse_qs(dest.query) == {"q": ["DEMO"], "page": ["2"], "per_page": ["1"]}
    result = client.get(saved.location)
    assert "临时密码已设置" in result.text and "测试成员乙" in result.text
    member = app.test_client()
    login(member, "demo_one")
    assert member.get(edit_url).status_code == 403


def test_admin_can_permanently_delete_inactive_account(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        target = create_user("retired-user")
        target.is_active = False
        db.session.add(AppMembership(user_id=target.id, client_id="todo"))
        db.session.add(
            AuditLog(
                actor_user_id=target.id,
                target_user_id=target.id,
                action="test.user_activity",
                ip_address="127.0.0.1",
            )
        )
        db.session.commit()
        target_id = target.id

    assert login(client, "admin").status_code == 302
    page = client.get("/admin")
    assert f'/admin/users/{target_id}/delete' in page.text
    response = client.post(
        f"/admin/users/{target_id}/delete",
        data={"csrf_token": csrf_from(page)},
    )

    assert response.status_code == 302
    with app.app_context():
        assert db.session.get(User, target_id) is None
        assert not db.session.scalars(
            select(LoginAlias).where(LoginAlias.user_id == target_id)
        ).all()
        assert not db.session.scalars(
            select(AppMembership).where(AppMembership.user_id == target_id)
        ).all()
        retained_log = db.session.scalar(
            select(AuditLog).where(AuditLog.action == "test.user_activity")
        )
        assert retained_log.actor_user_id is None
        assert retained_log.target_user_id is None
        deleted_log = db.session.scalar(
            select(AuditLog).where(AuditLog.action == "admin.user_deleted")
        )
        assert deleted_log.details["targetUsername"] == "retired-user"


def test_admin_delete_requires_an_inactive_account_without_pending_logout(app, client):
    with app.app_context():
        create_user("admin", admin=True)
        active = create_user("active-user")
        inactive = create_user("pending-user")
        inactive.is_active = False
        db.session.add(
            BackchannelJob(
                user_id=inactive.id,
                client_id="todo",
                reason="account_disabled",
            )
        )
        db.session.commit()
        active_id = active.id
        inactive_id = inactive.id

    assert login(client, "admin").status_code == 302
    page = client.get("/admin")
    csrf_token = csrf_from(page)
    assert (
        client.post(
            f"/admin/users/{active_id}/delete",
            data={"csrf_token": csrf_token},
        ).status_code
        == 409
    )
    page = client.get("/admin")
    assert (
        client.post(
            f"/admin/users/{inactive_id}/delete",
            data={"csrf_token": csrf_from(page)},
        ).status_code
        == 409
    )
    with app.app_context():
        assert db.session.get(User, active_id) is not None
        assert db.session.get(User, inactive_id) is not None


def test_csrf_is_required(client):
    response = client.post(
        "/register",
        data={
            "username": "alice",
            "display_name": "Alice",
            "password": "password-123",
            "confirm_password": "password-123",
            "accept_terms": "yes",
        },
    )
    assert response.status_code == 400


def test_login_rate_limit_counts_failures_only(app, client):
    with app.app_context():
        create_user()
    app.config["LOGIN_LIMIT_PER_15_MINUTES"] = 2
    assert login(client, password="wrong-one").status_code == 401
    assert login(client, password="wrong-two").status_code == 401
    assert login(client).status_code == 429


def test_successful_logins_do_not_consume_failure_limit(app, client):
    with app.app_context():
        create_user()
    app.config["LOGIN_LIMIT_PER_15_MINUTES"] = 1
    assert login(client).status_code == 302
    client.post("/logout", data={"csrf_token": csrf_from(client.get("/account"))})
    assert login(client).status_code == 302
