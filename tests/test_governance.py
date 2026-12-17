from datetime import timedelta
from urllib.parse import urlsplit

import pytest
from sqlalchemy import select

from app.extensions import db
from app.governance import cipher, deliver_email_jobs, request_verification
from app.models import (
    AppMembership,
    BackchannelJob,
    EmailJob,
    EmailVerification,
    User,
    utc_now,
)
from tests.conftest import create_user, csrf_from


def eligible():
    user = create_user()
    user.email = "alice@example.test"
    user.email_verified_at = utc_now() - timedelta(hours=72, seconds=1)
    user.first_email_verified_at = user.email_verified_at
    db.session.commit()
    return user


@pytest.mark.parametrize(
    ("action", "linked", "message"),
    [
        ("ban", False, "Account banned."),
        ("ban", True, "Account banned. Sign-out notifications have been queued."),
        ("unban", True, "Account ban lifted."),
    ],
)
def test_restriction_feedback_matches_action_and_queue(app, client, action, linked, message):
    from tests.test_accounts import login, oauth_client

    with app.app_context():
        create_user(admin=True)
        target = create_user("member")
        target_id = target.id
        target.is_active = action != "unban"
        if linked:
            db.session.add_all(
                [
                    oauth_client("todo"),
                    AppMembership(user_id=target_id, client_id="todo"),
                ]
            )
        db.session.commit()
    login(client)
    response = client.post(
        f"/admin/users/{target_id}/restriction",
        data={
            "action": action,
            "reason": "test",
            "csrf_token": csrf_from(client.get("/admin?lang=en")),
        },
        follow_redirects=True,
    )
    assert response.status_code == 200 and f">{message}</div>" in response.text
    with app.app_context():
        jobs = db.session.scalars(select(BackchannelJob).where(BackchannelJob.user_id == target_id))
        assert [job.client_id for job in jobs] == (["todo"] if action == "ban" and linked else [])


@pytest.mark.parametrize("replace_in_flight", [False, True])
def test_mail_ack_survives_deleted_account_and_job_id_reuse(
    app,
    client,
    monkeypatch,
    replace_in_flight,
):
    from types import SimpleNamespace

    from tests.test_accounts import login

    keys = []
    with app.app_context():
        create_user("manager", admin=True)
    login(client, username="manager")
    csrf = csrf_from(client.get("/admin"))
    with app.test_request_context():
        user_id = create_user().id
        request_verification(user_id, "alice@example.test")
        first_job_id = db.session.scalar(select(EmailJob.id))
        db.session.get(User, user_id).is_active = False
        db.session.commit()

        def enqueue_replacement():
            request_verification(create_user("other").id, "other@example.test")
            assert db.session.scalar(select(EmailJob.id)) == first_job_id

        def post(_url, *, headers, **_kwargs):
            keys.append(headers["Idempotency-Key"])
            if len(keys) == 1:
                response = client.post(f"/admin/users/{user_id}/delete", data={"csrf_token": csrf})
                assert response.status_code == 302
                if replace_in_flight:
                    # A second worker leases the new job while the first awaits its receipt.
                    with app.app_context(), app.test_request_context():
                        enqueue_replacement()
                        other = db.session.get(EmailJob, first_job_id)
                        other.status, other.attempts = "sending", 1
                        other.lease_until = utc_now() + timedelta(seconds=60)
                        db.session.commit()
            return SimpleNamespace(status_code=503 if len(keys) == 2 else 202)

        monkeypatch.setattr("app.governance.requests.post", post)
        deliver_email_jobs(limit=1)
        if replace_in_flight:
            other = db.session.get(EmailJob, first_job_id)
            assert other.status == "sending" and other.attempts == 1 and other.payload_encrypted
            other.lease_until = utc_now()
            db.session.commit()
        else:
            assert db.session.get(EmailJob, first_job_id) is None
            enqueue_replacement()
        deliver_email_jobs(limit=1)
        replacement = db.session.get(EmailJob, first_job_id)
        assert replacement.status == "pending" and replacement.payload_encrypted
        replacement.next_attempt_at = utc_now()
        db.session.commit()
        deliver_email_jobs(limit=1)
        assert db.session.get(EmailJob, first_job_id).status == "sent"
        assert keys[0] != keys[1] == keys[2]


def test_verification_get_does_not_consume_and_post_is_one_time(app, client):
    with app.test_request_context():
        user_id = create_user().id
        request_verification(user_id, "alice@example.test")
        job = db.session.scalar(select(EmailJob))
        link = cipher().decrypt(job.payload_encrypted.encode()).decode()
        assert "alice@example.test" not in job.payload_encrypted
    path = urlsplit(link).path + "?" + urlsplit(link).query
    page = client.get(path)
    assert page.status_code == 200
    with app.app_context():
        assert db.session.scalar(select(EmailVerification)).consumed_at is None
    assert client.post(path, data={"csrf_token": csrf_from(page)}).status_code == 302
    with app.app_context():
        assert db.session.get(User, user_id).email_verified_at is not None
    assert client.post(path, data={"csrf_token": csrf_from(page)}).status_code == 400


def test_signed_in_email_confirmation_shows_verified_state_without_invitations(app, client):
    from tests.test_accounts import login

    with app.test_request_context():
        user = create_user()
        request_verification(user.id, "confirmed@example.test")
        path = urlsplit(
            cipher()
            .decrypt(db.session.scalar(select(EmailJob)).payload_encrypted.encode())
            .decode()
        )
    login(client)
    confirmation = path.path + "?" + path.query
    page = client.get(confirmation)
    response = client.post(
        confirmation, data={"csrf_token": csrf_from(page)}, follow_redirects=True
    )
    assert response.history[0].headers["Location"] == "/account#email"
    panel = response.text.split('<section id="email"', 1)[1].split("</section>", 1)[0]
    assert "邮箱验证成功" in panel and 'class="status-badge verified"' in panel
    assert 'value="confirmed@example.test"' in panel and "邀请" not in response.text


def test_client_status_requires_credentials_and_app_membership(app, client):
    from app.models import AppMembership
    from tests.test_accounts import oauth_client

    with app.app_context():
        user = create_user()
        subject = user.sub
        db.session.add(oauth_client("wiki"))
        user_id = user.id
        db.session.commit()
    path = "/api/client/account-status?sub=" + subject
    assert client.get(path).status_code == 401
    assert client.get(path, auth=("wiki", "wrong")).status_code == 401
    assert client.get(path, auth=("wiki", "wiki-client-secret")).status_code == 404
    with app.app_context():
        db.session.add(AppMembership(user_id=user_id, client_id="wiki"))
        db.session.commit()
    response = client.get(path, auth=("wiki", "wiki-client-secret"))
    assert response.status_code == 200
    assert response.json["active"] is True
    assert response.json["emailVerified"] is False
