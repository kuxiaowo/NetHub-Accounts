from __future__ import annotations

import threading
import time
import uuid
from datetime import timedelta

import requests
from flask import current_app
from joserfc import jwt

from .backchannel_repository import get_backchannel_repository
from .models import BackchannelJob, User, utc_now
from .oidc import get_signing_key

LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def queue_logout(user: User, reason: str, sid: str | None = None) -> int:
    return get_backchannel_repository().queue(user.id, reason, sid)


def _logout_token(job: BackchannelJob, user: User) -> str:
    now = int(time.time())
    claims = {
        "iss": current_app.config["OIDC_ISSUER"],
        "aud": [job.client_id],
        "iat": now,
        "jti": str(uuid.uuid4()),
        "sub": user.sub,
        "events": {LOGOUT_EVENT: {}},
    }
    if job.sid:
        claims["sid"] = job.sid
    key, key_id = get_signing_key()
    return jwt.encode({"alg": "RS256", "kid": key_id}, claims, key)


def deliver_pending_jobs(limit: int = 10) -> dict[str, int]:
    now = utc_now()
    repository = get_backchannel_repository()
    jobs = repository.pending(now, limit)
    delivered = failed = 0
    timeout = current_app.config["BACKCHANNEL_TIMEOUT_SECONDS"]
    for job, client, user in jobs:
        started = utc_now()
        lease_until = started + timedelta(seconds=max(60, 3 * timeout))
        if not repository.mark_processing(job, started, lease_until):
            continue
        failure = None
        if client is None or user is None or not client.backchannel_logout_uri:
            failure = "client or user no longer exists"
        else:
            try:
                response = requests.post(
                    client.backchannel_logout_uri,
                    data={"logout_token": _logout_token(job, user)},
                    timeout=timeout,
                    allow_redirects=False,
                    headers={"User-Agent": "NetHub-Accounts/1.0"},
                )
                if response.status_code not in (200, 204):
                    failure = f"unexpected logout response: HTTP {response.status_code}"
            except requests.RequestException as exc:
                failure = str(exc)
        if failure is None:
            delivered += repository.mark_delivered(job, lease_until, utc_now())
        else:
            delay = min(3600, 30 * (2 ** min(job.attempts + 1, 7)))
            failed += repository.mark_failed(
                job, lease_until, failure, utc_now() + timedelta(seconds=delay)
            )
    return {"delivered": delivered, "failed": failed}


def start_worker(app) -> None:
    if not app.config.get("BACKCHANNEL_WORKER_ENABLED") or app.testing:
        return

    def run() -> None:
        next_retention = 0
        while True:
            time.sleep(app.config["BACKCHANNEL_POLL_SECONDS"])
            try:
                with app.app_context():
                    from .security import cleanup_expired

                    cleanup_expired()
                    deliver_pending_jobs()
                    from .governance import cleanup_records, deliver_email_jobs
                    deliver_email_jobs()
                    if time.monotonic() >= next_retention:
                        cleanup_records()
                        next_retention = time.monotonic() + 86400
            except Exception:
                app.logger.exception("back-channel logout worker failed")

    threading.Thread(target=run, name="backchannel-worker", daemon=True).start()
