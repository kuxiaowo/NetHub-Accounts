import json

from sqlalchemy import select

from app.analytics import parse_line
from app.extensions import db
from app.models import AppMembership, NicknameRequest, User
from tests.conftest import create_user, csrf_from
from tests.test_accounts import login, oauth_client
from tests.test_analytics import record


def post(client, url, **data):
    data["csrf_token"] = csrf_from(client.get("/account"))
    return client.post(url, data=data)


def test_school_provisions_individual_accounts(app, client):
    for path in ("/register", "/account/invitations", "/account/avatar"):
        assert client.get(path).status_code == 404
        assert client.post(path).status_code == 404
    with app.app_context():
        create_user(admin=True)
    login(client)
    assert client.get("/admin?view=new").status_code == 200
    assert client.post("/admin/users").status_code == 400
    data = dict(username="林同学", temporary_password="temporary-123", nickname="invalid")
    assert post(client, "/admin/users", **data).status_code == 303
    assert post(client, "/admin/users", **data).location.endswith("view=new")
    with app.app_context():
        user = db.session.execute(select(User).filter_by(username="林同学")).scalar_one()
        assert user.nickname == user.username and user.must_change_password
        assert not user.is_system_admin


def test_review_flow_and_service_visibility(app, client):
    with app.app_context():
        create_user(admin=True)
        member = create_user("student")
        wiki = oauth_client("wiki")
        db.session.add_all([wiki, AppMembership(user_id=member.id, client_id="wiki")])
        db.session.commit()
        url = f"/admin/applications/{wiki.id}"
        reset = f"/admin/users/{member.id}/reset-nickname"
        status_url = "/api/client/account-status?sub=" + member.sub
    admin = app.test_client()
    login(admin)
    login(client, "student")

    def status():
        return client.get(status_url, auth=("wiki", "wiki-client-secret")).json

    def submit(name):
        return post(client, "/account", action="nickname", nickname=name, username="tampered")

    assert post(client, url, field="is_active", enabled="0").status_code == 403
    page = client.get("/account").text
    profile = page.split('<section id="profile"', 1)[1].split("</section>", 1)[0]
    summary, dialog = profile.split('<dialog id="nickname-dialog"', 1)
    assert "<input" not in summary
    assert "<bdi>student</bdi>" in summary and "<bdi>Student</bdi>" in summary
    assert 'aria-controls="nickname-dialog"' in summary and 'name="nickname"' in dialog
    assert submit("新昵称").status_code == 303
    pending = client.get("/account").text
    assert 'role="status">已提交审核' in pending and '待审核昵称 · <bdi>新昵称</bdi>' in pending
    assert '<dialog id="nickname-dialog"' in pending
    assert submit("新昵称").status_code == 409
    assert submit("最新申请").status_code == 303
    assert post(admin, "/admin/nicknames/1", decision="approved").status_code == 409
    with app.app_context():
        old = db.session.get(NicknameRequest, 1)
        assert old.status == "cancelled" and old.decided_at is not None
        active = db.session.scalars(select(NicknameRequest).filter_by(status="pending")).one()
        assert active.nickname == "最新申请"
    assert status()["nickname"] == "Student" and status()["username"] == "student"
    queue = admin.get("/admin?view=reviews").text
    assert "最新申请" in queue and "新昵称" not in queue
    for index, decision in enumerate(["rejected", "approved"], start=2):
        if decision == "approved":
            assert submit("审核通过").status_code == 303
        review = f"/admin/nicknames/{index}"
        assert post(client, review, decision=decision).status_code == 403
        response = post(admin, review, decision=decision)
        assert response.status_code == 303
        assert response.headers["X-Nethub-Operation"] == "admin.nickname." + decision
        assert post(admin, review, decision=decision).status_code == 409
        assert status()["nickname"] == ("Student" if decision == "rejected" else "审核通过")
        page = client.get("/account").text
        assert '<dialog id="nickname-dialog"' in page
        assert ('<bdi>审核通过</bdi>' in page) == (decision == "approved")
    assert admin.get("/admin?view=history").status_code == 200
    assert submit("再次申请").status_code == 303
    assert post(admin, reset).status_code == 303
    assert status()["nickname"] == "student"
    with app.app_context():
        assert db.session.get(NicknameRequest, 4).status == "cancelled"
    assert "https://wiki.test/" in client.get("/").text
    assert admin.get("/admin?view=applications").status_code == 200
    assert post(admin, url, field="show_on_homepage", enabled="0").status_code == 303
    assert "https://wiki.test/" not in client.get("/").text and status()["active"]
    assert post(admin, url, field="is_active", enabled="0").status_code == 303
    assert not status()["active"]
    assert admin.get("/admin/audit").status_code == 200
    for kind in ["overview", "admin", "security", "member", "device", "access"]:
        assert admin.get("/admin/analytics?category=" + kind).status_code == 200


def test_operation_categories_never_capture_payloads():
    for path, method, operation, expected in [
        ("/admin/users", "POST", "admin.created", "admin"),
        ("/account", "POST", "account.password_changed", "security"),
        ("/account", "POST", "nickname.submitted", "member"),
        ("/__nethub/client-info", "POST", "", "device"),
        ("/", "GET", "", "access"),
    ]:
        event = json.loads(record())
        event["request"].update(uri=path + "?nickname=secret", method=method)
        event["operation"] = operation
        row = parse_line(json.dumps(event).encode(), ())
        assert row["operation"] == operation and row["category"] == expected
        assert "secret" not in str(row)
