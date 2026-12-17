from __future__ import annotations

from datetime import timedelta

import pytest
from requests import Response
from sqlalchemy import select

from app.backchannel import deliver_pending_jobs
from app.backchannel_repository import D1BackchannelRepository, SQLiteBackchannelRepository
from app.extensions import db
from app.models import AppMembership, BackchannelJob, OAuth2Client, WebSession, utc_now
from tests.conftest import client_secret_hash, create_user, csrf_from
from tests.test_accounts import login


@pytest.mark.parametrize("reason,status", [
    ("logout_all", 204), ("password_changed", 200), ("logout_all", 302),
])
def test_user_action_queues_and_delivers_backchannel(app, client, monkeypatch, reason, status):
    with app.app_context():
        user = create_user()
        oauth_client = OAuth2Client(
            client_id="todo",
            client_secret=client_secret_hash("secret"),
            client_id_issued_at=1,
            client_secret_expires_at=0,
            launch_uri="https://todo.test/",
            backchannel_logout_uri="https://todo.test/auth/backchannel-logout",
            is_active=True,
        )
        oauth_client.set_client_metadata(
            {
                "client_name": "Todo",
                "redirect_uris": ["https://todo.test/auth/callback"],
                "scope": "openid profile",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_basic",
            }
        )
        db.session.add(oauth_client)
        db.session.add(AppMembership(user_id=user.id, client_id="todo"))
        db.session.commit()
        user_id = user.id

    login(client)
    if reason == "logout_all":
        page = client.get("/oauth/logout")
        assert 'href="/account"' in page.text and ">取消</a>" in page.text
        response = client.post("/oauth/logout", data={"csrf_token": csrf_from(page)})
    else:
        response = client.post(
            "/account",
            data={
                "csrf_token": csrf_from(client.get("/account")),
                "action": "password",
                "current_password": "password-123",
                "new_password": "new-password-456",
                "confirm_password": "new-password-456",
            },
        )
    assert response.status_code == 302
    with app.app_context():
        sessions = db.session.scalars(select(WebSession).where(WebSession.user_id == user_id)).all()
        assert any(item.revoked_at is not None for item in sessions)
        active_count = sum(item.revoked_at is None for item in sessions)
        assert active_count == int(reason == "password_changed")
        job = db.session.scalar(select(BackchannelJob))
        assert job.status == "pending" and job.reason == reason

    sent = {}

    def fake_post(url, data, **kwargs):
        assert kwargs["allow_redirects"] is False
        sent["url"] = url
        sent["logout_token"] = data["logout_token"]
        response = Response()
        response.status_code = status
        return response

    monkeypatch.setattr("app.backchannel.requests.post", fake_post)
    with app.app_context():
        expected = status in (200, 204)
        assert deliver_pending_jobs() == {"delivered": int(expected), "failed": int(not expected)}
        job = db.session.scalar(select(BackchannelJob))
        assert job.status == ("delivered" if expected else "failed")
        if not expected:
            assert str(status) in job.last_error and job.next_attempt_at > utc_now()
    assert sent["url"] == "https://todo.test/auth/backchannel-logout"
    assert sent["logout_token"]


class LocalGateway:
    """Exercise the D1 repository's SQL against the same disposable SQLite schema."""

    def execute(self, sql, params=()):
        with db.engine.begin() as connection:
            result = connection.exec_driver_sql(sql, tuple(params))
            rows = [dict(row) for row in result.mappings()] if result.returns_rows else []
            return {"rows": rows, "meta": {"changes": result.rowcount}}


@pytest.mark.parametrize("backend", ["sqlite", "d1"])
def test_interrupted_delivery_can_be_reclaimed_without_stale_ack(app, backend):
    with app.app_context():
        user = create_user()
        now = utc_now()
        job = BackchannelJob(
            user_id=user.id, client_id="todo", reason="logout_all",
            status="processing", next_attempt_at=now - timedelta(seconds=1),
        )
        db.session.add(job)
        db.session.commit()
        repo = (SQLiteBackchannelRepository() if backend == "sqlite"
                else D1BackchannelRepository(LocalGateway()))
        [(job, _, _)] = repo.pending(now, 10)
        lease = now + timedelta(minutes=1)
        assert repo.mark_processing(job, now, lease)
        assert repo.pending(now, 10) == []
        assert not repo.mark_processing(job, now, lease)
        # A process restart loses the worker, not the notification. The former
        # owner must not overwrite a newer attempt's outcome if it resumes.
        [(retry, _, _)] = repo.pending(lease, 10)
        next_lease = lease + timedelta(minutes=1)
        assert repo.mark_processing(retry, lease, next_lease)
        assert not repo.mark_failed(job, lease, "late", next_lease)
        assert not repo.mark_delivered(job, lease, next_lease)
        assert repo.mark_delivered(retry, next_lease, next_lease)
        assert repo.pending(next_lease, 10) == []
