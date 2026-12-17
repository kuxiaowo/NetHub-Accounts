from __future__ import annotations

import secrets
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

from authlib.oauth2 import OAuth2Error
from authlib.oidc.core.errors import LoginRequiredError
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError

from .account_repository import AccountConflictError, account_repository
from .admin_repository import USER_SEARCH, admin_repository
from .avatar_gateway import AvatarGatewayError
from .avatars import (
    AvatarError,
    avatar_response,
    delete_avatar_file,
    normalize_avatar_color,
    staged_avatar_upload,
    store_avatar,
)
from .backchannel import deliver_pending_jobs, queue_logout
from .community_features import (
    community_features,
    invite_registration_enabled,
    set_community_feature,
)
from .extensions import authorization, db
from .i18n import translate
from .models import (
    AppMembership,
    AuditLog,
    BackchannelJob,
    Invitation,
    LegacyCredential,
    LoginAlias,
    OAuth2Client,
    User,
    utc_now,
)
from .oidc import public_jwks, require_oauth, userinfo_payload
from .security import (
    audit,
    authenticate,
    clear_session_cookie,
    client_ip,
    create_web_session,
    csrf_token,
    hash_password,
    normalize_username,
    rate_limited,
    record_rate_event,
    revoke_session,
    revoke_user_access,
    revoke_user_oauth_tokens,
    revoke_user_sessions,
    safe_next,
    set_session_cookie,
    token_digest,
    validate_csrf,
)
from .turnstile import TurnstileUnavailable, verify_turnstile

web = Blueprint("web", __name__)

HOME_CLIENT_META = {
    "todo": {
        "name": "TodoList",
        "preview": "previews/todolist.webp",
        "preview_alt": "TodoList 深色模式周视图网页预览",
        "order": 0,
    },
    "techx": {
        "name": "TechX心情晴雨表",
        "preview": "previews/mood-meter-redacted.png",
        "preview_alt": "TechX心情晴雨表的每日心情量表网页预览，用户名已模糊",
        "order": 1,
    },
    "campus-wiki": {
        "name": "Campus Wiki",
        "preview": "previews/campus-wiki.webp",
        "preview_alt": "Campus Wiki 网页预览",
        "order": 2,
    },
    "cas": {
        "name": "Codex笔记中心",
        "preview": "previews/codex-notes-redacted.png",
        "preview_alt": "Codex笔记中心的栏目导航和笔记图集网页预览，用户名已模糊",
        "order": 3,
    },
}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            return redirect(url_for("web.login", next=safe_next(request.full_path.rstrip("?"))))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not g.current_user.is_system_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def require_csrf() -> None:
    if not validate_csrf(request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")):
        abort(400, "CSRF validation failed")


def continue_after_form(destination: str):
    """End a form navigation before continuing an OAuth redirect flow.

    Chromium applies ``form-action`` to every redirect in a form submission.
    Rendering a same-origin continuation page keeps the strict CSP while making
    the following OAuth navigation a regular top-level navigation.
    """
    if urlsplit(destination).path != "/oauth/authorize":
        return redirect(destination)
    response = make_response(render_template("continue.html", destination=destination))
    response.headers["Cache-Control"] = "no-store"
    return response


def record_admin_action(action: str) -> None:
    subject = str(g.current_user.id)
    if rate_limited("admin", subject, seconds=900, limit=60):
        abort(429, "管理员操作过于频繁，请稍后再试")
    record_rate_event("admin", subject, True)
    audit(action, target=g.current_user)
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
        db.session.commit()


def _create_user(username: str, display_name: str, password: str, *, admin: bool = False) -> User:
    username, username_key = normalize_username(username)
    display_name = display_name.strip()
    if not display_name or len(display_name) > 80:
        raise ValueError("显示名称需要在 1-80 个字符之间")
    item = User(
        username=username,
        username_key=username_key,
        display_name=display_name,
        password_hash=hash_password(password),
        is_system_admin=admin,
        terms_accepted_at=utc_now(),
    )
    db.session.add(item)
    db.session.flush()
    db.session.add(
        LoginAlias(user_id=item.id, alias=username, alias_key=username_key, source="central")
    )
    return item


@web.app_context_processor
def template_context():
    return {
        "current_user": getattr(g, "current_user", None),
        "csrf_token": csrf_token,
        "registration_enabled": current_app.config["REGISTRATION_ENABLED"],
        "invite_registration_enabled": invite_registration_enabled,
    }


@web.get("/")
def home():
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        clients, memberships = account_repository().home_data(
            g.current_user.id if g.current_user else None
        )
    else:
        clients = db.session.scalars(
            select(OAuth2Client).where(OAuth2Client.is_active.is_(True)).order_by(OAuth2Client.id)
        ).all()
        memberships = set()
        if g.current_user:
            memberships = set(
                db.session.scalars(
                    select(AppMembership.client_id).where(
                        AppMembership.user_id == g.current_user.id
                    )
                ).all()
            )
    clients.sort(
        key=lambda client: (
            HOME_CLIENT_META.get(client.client_id, {}).get("order", len(HOME_CLIENT_META)),
            client.client_id,
        )
    )
    return render_template(
        "home.html",
        clients=clients,
        memberships=memberships,
        home_client_meta=HOME_CLIENT_META,
    )


@web.get("/health")
def health():
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        current_app.extensions["d1_gateway_client"].execute("SELECT 1 AS ok")
    else:
        db.session.execute(select(1)).scalar_one()
    return jsonify(status="ok")


@web.route("/register", methods=["GET", "POST"])
def register():
    if g.current_user:
        return redirect(safe_next(request.values.get("next"), url_for("web.account")))
    if not current_app.config["REGISTRATION_ENABLED"]:
        return render_template("register.html", disabled=True), 403
    next_url = safe_next(request.values.get("next"))
    if request.method == "POST":
        require_csrf()
        try:
            verified = verify_turnstile("register")
        except TurnstileUnavailable:
            flash("人机验证服务暂时不可用，请稍后重试。", "error")
            return render_template("register.html", disabled=False), 503
        if not verified:
            flash("请完成人机验证后重试。", "error")
            return render_template("register.html", disabled=False), 400
        subject = request.remote_addr or "unknown"
        if rate_limited(
            "register",
            subject,
            seconds=86400,
            limit=current_app.config["REGISTER_LIMIT_PER_DAY"],
        ):
            flash("注册尝试过于频繁，请稍后再试。", "error")
            return render_template("register.html", disabled=False), 429
        if request.form.get("accept_terms") != "yes":
            flash("请先同意统一账号隐私说明。", "error")
            return render_template("register.html", disabled=False), 400
        password = request.form.get("password", "")
        if password != request.form.get("confirm_password", ""):
            flash("两次输入的密码不一致。", "error")
            return render_template("register.html", disabled=False), 400
        from .governance import normalize_email, redeem_invitation, request_verification, write_lock
        if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "sqlite":
            abort(503, "注册需要 SQLite 主库")
        try:
            email = normalize_email(request.form.get("email", ""))
            if (
                not current_app.config.get("RESEND_API_KEY")
                or not current_app.config.get("MAIL_FROM")
            ):
                raise ValueError("邮件验证服务尚未配置，请联系管理员")
            with write_lock():
                user = _create_user(request.form.get("username", ""),
                                    request.form.get("display_name", ""), password)
                user.email = email
                if invite_registration_enabled():
                    redeem_invitation(request.form.get("invite", ""), user)
                record_rate_event("register", subject, True)
                audit("auth.register", target=user)
                session, raw_token = create_web_session(user)
                request_verification(user.id, email, locked=True)
        except (ValueError, IntegrityError, AccountConflictError) as exc:
            db.session.rollback()
            record_rate_event("register", subject, False)
            db.session.commit()
            flash(str(exc) if isinstance(exc, ValueError) else "用户名或邮箱已存在", "error")
            status = 400 if isinstance(exc, ValueError) else 409
            return render_template("register.html", disabled=False), status
        response = continue_after_form(next_url or url_for("web.account"))
        set_session_cookie(response, raw_token)
        return response
    return render_template("register.html", disabled=False)


@web.route("/login", methods=["GET", "POST"])
def login():
    next_url = safe_next(request.values.get("next"))
    if g.current_user:
        return redirect(next_url or url_for("web.account"))
    if request.method == "POST":
        require_csrf()
        try:
            verified = verify_turnstile("login")
        except TurnstileUnavailable:
            flash("人机验证服务暂时不可用，请稍后重试。", "error")
            return render_template("login.html"), 503
        if not verified:
            flash("请完成人机验证后重试。", "error")
            return render_template("login.html"), 400
        username = request.form.get("username", "")
        subject = f"{request.remote_addr or ''}|{username.strip().casefold()}"
        if rate_limited(
            "login",
            subject,
            seconds=900,
            limit=current_app.config["LOGIN_LIMIT_PER_15_MINUTES"],
            failures_only=True,
        ):
            flash("登录失败次数过多，请稍后再试。", "error")
            return render_template("login.html"), 429
        user = authenticate(username, request.form.get("password", ""))
        record_rate_event("login", subject, user is not None)
        if user is None:
            audit("auth.login_failed", details={"username": username.strip()[:64]})
            if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
                db.session.commit()
            flash("用户名或密码错误。", "error")
            return render_template("login.html"), 401
        audit("auth.login", target=user)
        session, raw_token = create_web_session(user)
        if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
            db.session.commit()
        destination = next_url or url_for("web.account")
        if user.must_change_password:
            destination = url_for("web.account", next=destination)
            flash("这是临时密码，请先设置新密码。", "warning")
        response = continue_after_form(destination)
        set_session_cookie(response, raw_token)
        return response
    return render_template("login.html")


@web.post("/logout")
@login_required
def logout():
    require_csrf()
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        revoke_session(g.auth_session.sid)
    else:
        g.auth_session.revoked_at = utc_now()
    audit("auth.logout", target=g.current_user)
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
        db.session.commit()
    response = redirect(url_for("web.home"))
    clear_session_cookie(response)
    return response


@web.route("/account", methods=["GET", "POST"])
@login_required
def account():
    d1 = current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1"
    if request.method == "POST":
        require_csrf()
        action = request.form.get("action")
        if action == "profile":
            display_name = request.form.get("display_name", "").strip()
            if not display_name or len(display_name) > 80:
                flash("显示名称需要在 1-80 个字符之间。", "error")
            else:
                if d1:
                    if not account_repository().update_profile(
                        g.current_user.id, display_name, ip=client_ip()
                    ):
                        abort(409, "账号已被删除")
                else:
                    g.current_user.display_name = display_name
                    audit("account.profile_updated", target=g.current_user)
                    db.session.commit()
                g.current_user.display_name = display_name
                flash("资料已更新。", "success")
        elif action == "password":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            if new_password != request.form.get("confirm_password", ""):
                flash("两次输入的新密码不一致。", "error")
            elif authenticate(g.current_user.username, current_password) is None:
                flash("当前密码错误。", "error")
            else:
                try:
                    password_hash = hash_password(new_password)
                except ValueError as exc:
                    flash(str(exc), "error")
                else:
                    if d1:
                        now = utc_now()
                        raw_token = secrets.token_urlsafe(48)
                        session_values = {
                            "sid": secrets.token_urlsafe(27)[:36],
                            "token_hash": token_digest(raw_token),
                            "user_id": g.current_user.id,
                            "csrf_token": secrets.token_urlsafe(32),
                            "auth_time": int(now.timestamp()),
                            "created_at": now,
                            "last_seen_at": now,
                            "idle_expires_at": now
                            + timedelta(seconds=current_app.config["SESSION_IDLE_SECONDS"]),
                            "absolute_expires_at": now
                            + timedelta(seconds=current_app.config["SESSION_ABSOLUTE_SECONDS"]),
                        }
                        if not account_repository().change_password(
                            g.current_user.id, password_hash, session_values, ip=client_ip()
                        ):
                            abort(409, "账号已被删除")
                    else:
                        g.current_user.password_hash = password_hash
                        g.current_user.must_change_password = False
                        for credential in db.session.scalars(
                            select(LegacyCredential).where(
                                LegacyCredential.user_id == g.current_user.id
                            )
                        ):
                            db.session.delete(credential)
                        revoke_user_sessions(g.current_user.id)
                        revoke_user_oauth_tokens(g.current_user.id)
                        audit("account.password_changed", target=g.current_user)
                        _new_session, raw_token = create_web_session(g.current_user)
                    queue_logout(g.current_user, "password_changed")
                    if not d1:
                        db.session.commit()
                    g.current_user.password_hash = password_hash
                    g.current_user.must_change_password = False
                    response = continue_after_form(
                        safe_next(request.args.get("next"), url_for("web.account"))
                    )
                    set_session_cookie(response, raw_token)
                    flash("密码已修改，其他会话已退出。", "success")
                    return response
        else:
            abort(400, "Unknown account action")
    return render_account_page()


def render_account_page(*, issued_invitation: dict | None = None):
    from .governance import personal_governance_details

    if current_app.config["ACCOUNTS_DATABASE_BACKEND"] == "d1":
        memberships, aliases = account_repository().account_details(g.current_user.id)
        governance_details = None
    else:
        memberships = db.session.execute(
            select(AppMembership, OAuth2Client)
            .join(OAuth2Client, OAuth2Client.client_id == AppMembership.client_id)
            .where(AppMembership.user_id == g.current_user.id)
            .order_by(AppMembership.first_authorized_at)
        ).all()
        aliases = db.session.scalars(
            select(LoginAlias)
            .where(LoginAlias.user_id == g.current_user.id)
            .order_by(LoginAlias.id)
        ).all()
        governance_details = personal_governance_details(g.current_user)
    return render_template(
        "account.html",
        memberships=memberships,
        aliases=aliases,
        governance_details=governance_details,
        issued_invitation=issued_invitation,
    )


@web.post("/account/avatar")
@login_required
def account_avatar_upload():
    require_csrf()
    upload = request.files.get("avatar")
    if upload is None:
        flash("请选择头像文件。", "error")
        return redirect(url_for("web.account"))
    old_filename = g.current_user.avatar_file
    new_filename = None
    try:
        with staged_avatar_upload(upload.stream) as temporary_path:
            new_filename = store_avatar(g.current_user, temporary_path)
        if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
            if not account_repository().update_avatar(
                g.current_user.id,
                avatar_file=new_filename,
                action="account.avatar_updated",
                ip=client_ip(),
            ):
                abort(409, "账号已被删除")
        else:
            g.current_user.avatar_file = new_filename
            g.current_user.avatar_updated_at = utc_now()
            audit("account.avatar_updated", target=g.current_user)
            db.session.commit()
    except (AvatarError, AvatarGatewayError) as exc:
        if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
            db.session.rollback()
        if new_filename:
            try:
                delete_avatar_file(g.current_user, new_filename)
            except AvatarGatewayError:
                current_app.logger.exception("Could not remove avatar after failed update")
        message = str(exc) if isinstance(exc, AvatarError) else "头像存储服务暂不可用，请稍后重试。"
        flash(message, "error")
        return redirect(url_for("web.account"))
    except Exception:
        if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
            db.session.rollback()
        if new_filename:
            try:
                delete_avatar_file(g.current_user, new_filename)
            except AvatarGatewayError:
                current_app.logger.exception("Could not remove avatar after failed update")
        raise
    try:
        delete_avatar_file(g.current_user, old_filename)
    except AvatarGatewayError:
        current_app.logger.exception("Could not remove replaced avatar")
    flash("头像已更新。", "success")
    return redirect(url_for("web.account"))


@web.post("/account/avatar/delete")
@login_required
def account_avatar_delete():
    require_csrf()
    old_filename = g.current_user.avatar_file
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        if not account_repository().update_avatar(
            g.current_user.id,
            avatar_file=None,
            action="account.avatar_deleted",
            ip=client_ip(),
        ):
            abort(409, "账号已被删除")
    else:
        g.current_user.avatar_file = None
        g.current_user.avatar_updated_at = utc_now()
        audit("account.avatar_deleted", target=g.current_user)
        db.session.commit()
    try:
        delete_avatar_file(g.current_user, old_filename)
    except AvatarGatewayError:
        current_app.logger.exception("Could not remove deleted avatar")
    flash("头像已移除。", "success")
    return redirect(url_for("web.account"))


@web.post("/account/avatar/color")
@login_required
def account_avatar_color():
    require_csrf()
    raw_color = request.form.get("avatar_color", "").strip().lower()
    color = normalize_avatar_color(raw_color)
    if color != raw_color:
        flash("请选择有效的头像背景色。", "error")
        return redirect(url_for("web.account"))
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        if not account_repository().update_avatar_color(g.current_user.id, color, ip=client_ip()):
            abort(409, "账号已被删除")
    else:
        g.current_user.avatar_color = color
        g.current_user.avatar_updated_at = utc_now()
        audit("account.avatar_color_updated", target=g.current_user)
        db.session.commit()
    flash("头像背景色已更新。", "success")
    return redirect(url_for("web.account"))


@web.get("/avatars/<uuid:subject>")
def public_avatar(subject):
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        user = account_repository().find_by_sub(str(subject))
    else:
        user = db.session.scalar(select(User).where(User.sub == str(subject)))
    if user is None or user.merged_into_user_id is not None:
        abort(404)
    return avatar_response(user)


@web.get("/api/community-features")
def public_community_features():
    return jsonify(community_features())


@web.post("/admin/community-features/<name>")
@admin_required
def admin_community_feature(name):
    require_csrf()
    if name not in {"invitations", "comments", "messages"}:
        abort(404)
    value = request.form.get("enabled")
    if value not in {"0", "1"}:
        abort(400)
    if name == "invitations" and not current_app.config["REGISTRATION_ENABLED"]:
        abort(409, "注册暂未开放。")
    set_community_feature(name, value == "1")
    return redirect(url_for("web.admin", _anchor="community-features"), code=303)


def _admin_list_params():
    return {
        "q": request.args.get("q", "").strip(),
        "page": max(request.args.get("page", default=1, type=int) or 1, 1),
        "per_page": min(max(request.args.get("per_page", default=50, type=int) or 50, 1), 100),
    }


@web.get("/admin")
@admin_required
def admin():
    params = _admin_list_params()
    query, page, per_page = params["q"], params["page"], params["per_page"]
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        (
            users,
            clients,
            membership_map,
            failed_jobs,
            total_users,
            total_pages,
            page,
        ) = admin_repository().dashboard(page, per_page, query)
    else:
        count_stmt = select(func.count(User.id))
        users_stmt = select(User)
        if query:
            matches = text(USER_SEARCH).bindparams(query=query)
            count_stmt = count_stmt.where(matches)
            users_stmt = users_stmt.where(matches)
        total_users = db.session.scalar(count_stmt) or 0
        total_pages = max(1, (total_users + per_page - 1) // per_page)
        page = min(page, total_pages)
        users = db.session.scalars(
            users_stmt.order_by(User.id).offset((page - 1) * per_page).limit(per_page)
        ).all()
        clients = db.session.scalars(select(OAuth2Client).order_by(OAuth2Client.id)).all()
        client_names = {
            client.client_id: client.client_name or client.client_id for client in clients
        }
        membership_map: dict[int, list[str]] = {}
        user_ids = [user.id for user in users]
        if user_ids:
            memberships = db.session.execute(
                select(AppMembership.user_id, AppMembership.client_id)
                .where(AppMembership.user_id.in_(user_ids))
                .order_by(AppMembership.user_id, AppMembership.client_id)
            )
            for user_id, client_id in memberships:
                membership_map.setdefault(user_id, []).append(
                    client_names.get(client_id, client_id)
                )
        failed_jobs = db.session.scalar(
            select(func.count(BackchannelJob.id)).where(BackchannelJob.status == "failed")
        )
    return render_template(
        "admin.html",
        query=query,
        features=community_features(),
        users=users,
        clients=clients,
        membership_map=membership_map,
        failed_jobs=failed_jobs or 0,
        page=page,
        per_page=per_page,
        total_users=total_users,
        total_pages=total_pages,
    )


@web.post("/admin/users/<int:user_id>/reset-password")
@web.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"], endpoint="admin_edit_user")
@admin_required
def admin_reset_password(user_id: int):
    if request.method == "POST":
        require_csrf()
        record_admin_action("admin.reset_password_attempt")
    target = account_repository().get_user(user_id)
    if target is None:
        abort(404)
    list_params = _admin_list_params()
    if request.method != "POST":
        return render_template("admin_edit_user.html", target=target, list_params=list_params)
    try:
        password_hash = hash_password(request.form.get("temporary_password", ""))
    except ValueError as exc:
        flash(str(exc), "error")
        return render_template("admin_edit_user.html", target=target, list_params=list_params), 400
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        if not account_repository().reset_password(
            target.id, password_hash, g.current_user.id, client_ip()
        ):
            abort(409, "账号已被删除")
    else:
        target.password_hash = password_hash
        target.must_change_password = True
        for credential in db.session.scalars(
            select(LegacyCredential).where(LegacyCredential.user_id == target.id)
        ):
            db.session.delete(credential)
        revoke_user_access(target.id)
    queue_logout(target, "password_reset")
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
        audit("admin.password_reset", target=target)
        db.session.commit()
    flash("临时密码已设置，用户下次登录必须修改。", "users:success")
    return redirect(url_for("web.admin", _anchor="users", **list_params))


@web.post("/admin/users/<int:user_id>/delete")
@admin_required
def admin_delete_user(user_id: int):
    require_csrf()
    record_admin_action("admin.delete_user_attempt")
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        if user_id == g.current_user.id:
            abort(409, "不能删除自己的账号")
        target, error = admin_repository().delete_user(
            user_id, actor_id=g.current_user.id, ip=client_ip()
        )
        if error == "not_found":
            abort(404)
        if error == "active":
            abort(409, "请先停用账号，确认各网站会话退出后再删除")
        if error == "merge_target":
            abort(409, "该账号仍是其他已合并账号的目标，不能删除")
        if error == "pending_logout":
            abort(409, "该账号仍有未完成的退出通知，请处理后再删除")
        if error:
            abort(409, "账号状态已变化，请刷新后重试")
        delete_avatar_file(target, target.avatar_file)
        flash(translate("账号 {username} 已永久删除。", username=target.username), "success")
        return redirect(url_for("web.admin"))
    target = db.get_or_404(User, user_id)
    if target.id == g.current_user.id:
        abort(409, "不能删除自己的账号")
    if target.is_active:
        abort(409, "请先停用账号，确认各网站会话退出后再删除")
    if db.session.scalar(select(User.id).where(User.merged_into_user_id == target.id)):
        abort(409, "该账号仍是其他已合并账号的目标，不能删除")
    unfinished_logout_count = db.session.scalar(
        select(func.count(BackchannelJob.id)).where(
            BackchannelJob.user_id == target.id,
            BackchannelJob.status != "delivered",
        )
    )
    if int(unfinished_logout_count or 0):
        abort(409, "该账号仍有未完成的退出通知，请处理后再删除")

    target_sub = target.sub
    target_username = target.username
    avatar_filename = target.avatar_file
    for invitation in db.session.scalars(select(Invitation).where(
        (Invitation.inviter_id == target.id) | (Invitation.invitee_id == target.id)
    )):
        invitation.detached_at = utc_now()
        if invitation.inviter_id == target.id:
            invitation.inviter_id = None
            invitation.revoked_at = invitation.revoked_at or utc_now()
        if invitation.invitee_id == target.id:
            invitation.invitee_id = None
    for log in db.session.scalars(
        select(AuditLog).where(
            (AuditLog.actor_user_id == target.id) | (AuditLog.target_user_id == target.id)
        )
    ):
        if log.actor_user_id == target.id:
            log.actor_user_id = None
        if log.target_user_id == target.id:
            log.target_user_id = None
    audit(
        "admin.user_deleted",
        details={"targetSub": target_sub, "targetUsername": target_username},
    )
    db.session.delete(target)
    db.session.commit()
    delete_avatar_file(target, avatar_filename)
    flash(translate("账号 {username} 已永久删除。", username=target_username), "success")
    return redirect(url_for("web.admin"))


@web.post("/admin/users/merge")
@admin_required
def admin_merge_users():
    require_csrf()
    record_admin_action("admin.merge_users_attempt")
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        source_id = int(request.form.get("source_user_id", "0"))
        target_id = int(request.form.get("target_user_id", "0"))
        if source_id == g.current_user.id:
            abort(409, "不能把当前管理员账号作为合并来源")
        _source, _target, error = admin_repository().merge_users(
            source_id, target_id, actor_id=g.current_user.id, ip=client_ip()
        )
        if error == "not_found":
            abort(404)
        if error == "invalid":
            abort(409, "合并来源和目标无效")
        if error:
            abort(409, "账号状态已变化，请刷新后重试")
        flash("账号已经合并；来源账号已停用。", "success")
        return redirect(url_for("web.admin"))
    source = db.get_or_404(User, int(request.form.get("source_user_id", "0")))
    target = db.get_or_404(User, int(request.form.get("target_user_id", "0")))
    if source.id == target.id or source.merged_into_user_id or target.merged_into_user_id:
        abort(409, "合并来源和目标无效")
    if source.id == g.current_user.id:
        abort(409, "不能把当前管理员账号作为合并来源")
    for alias in list(source.aliases):
        alias.user_id = target.id
    for credential in db.session.scalars(
        select(LegacyCredential).where(LegacyCredential.user_id == source.id)
    ):
        credential.user_id = target.id
    # Queue logout while the source still owns its memberships. The lookup in
    # queue_logout triggers an autoflush, so doing this after the transfer would
    # lose the clients whose source-account sessions must be revoked.
    queue_logout(source, "account_merged")
    for membership in db.session.scalars(
        select(AppMembership).where(AppMembership.user_id == source.id)
    ):
        existing = db.session.scalar(
            select(AppMembership).where(
                AppMembership.user_id == target.id,
                AppMembership.client_id == membership.client_id,
            )
        )
        if existing:
            existing.first_authorized_at = min(
                existing.first_authorized_at, membership.first_authorized_at
            )
            existing.last_authorized_at = max(
                existing.last_authorized_at, membership.last_authorized_at
            )
            db.session.delete(membership)
        else:
            membership.user_id = target.id
    revoke_user_sessions(source.id)
    revoke_user_oauth_tokens(source.id)
    target.is_system_admin = target.is_system_admin or source.is_system_admin
    source.is_system_admin = False
    source.is_active = False
    source.merged_into_user_id = target.id
    for invitation in db.session.scalars(select(Invitation).where(
        Invitation.inviter_id == source.id, Invitation.redeemed_at.is_(None)
    )):
        invitation.revoked_at = invitation.revoked_at or utc_now()
    audit("admin.users_merged", target=target, details={"sourceSub": source.sub})
    db.session.commit()
    flash("账号已经合并；来源账号已停用。", "success")
    return redirect(url_for("web.admin"))


@web.get("/admin/audit")
@admin_required
def admin_audit():
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        logs = admin_repository().audit_logs()
    else:
        logs = db.session.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)).all()
    return render_template("audit.html", logs=logs)


@web.route("/admin/backchannel", methods=["GET", "POST"])
@admin_required
def admin_backchannel():
    if request.method == "POST":
        require_csrf()
        record_admin_action("admin.retry_backchannel")
        result = deliver_pending_jobs(50)
        flash(
            translate(
                "退出通知：成功 {delivered}，失败 {failed}。",
                delivered=result["delivered"],
                failed=result["failed"],
            ),
            "success",
        )
        return redirect(url_for("web.admin_backchannel"))
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        jobs = admin_repository().backchannel_jobs()
    else:
        jobs = db.session.scalars(
            select(BackchannelJob).order_by(BackchannelJob.id.desc()).limit(200)
        ).all()
    return render_template("backchannel.html", jobs=jobs)


@web.get("/.well-known/openid-configuration")
def discovery():
    issuer = current_app.config["OIDC_ISSUER"]
    return jsonify(
        issuer=issuer,
        authorization_endpoint=issuer + "/oauth/authorize",
        token_endpoint=issuer + "/oauth/token",
        userinfo_endpoint=issuer + "/oauth/userinfo",
        revocation_endpoint=issuer + "/oauth/revoke",
        end_session_endpoint=issuer + "/oauth/logout",
        jwks_uri=issuer + "/.well-known/jwks.json",
        response_types_supported=["code"],
        grant_types_supported=["authorization_code"],
        subject_types_supported=["public"],
        id_token_signing_alg_values_supported=["RS256"],
        token_endpoint_auth_methods_supported=["client_secret_basic"],
        code_challenge_methods_supported=["S256"],
        scopes_supported=["openid", "profile"],
        claims_supported=[
            "sub",
            "preferred_username",
            "name",
            "picture",
            "sid",
            "auth_time",
            "nonce",
        ],
    )


@web.get("/.well-known/jwks.json")
def jwks():
    return jsonify(public_jwks())


@web.get("/oauth/authorize")
def oauth_authorize():
    if not request.args.get("state") or not request.args.get("nonce"):
        return jsonify(
            error="invalid_request", error_description="state and nonce are required"
        ), 400
    if g.current_user is None:
        next_url = safe_next(request.full_path.rstrip("?"))
        prompt_values = set(request.args.get("prompt", "").split())
        if "none" in prompt_values:
            oauth_request = authorization.create_oauth2_request(request)
            try:
                grant = authorization.get_authorization_grant(oauth_request)
                redirect_uri = grant.validate_authorization_request()
            except OAuth2Error as error:
                error.state = oauth_request.payload.state
                return authorization.handle_error_response(oauth_request, error)
            error = LoginRequiredError(redirect_uri=redirect_uri)
            error.state = oauth_request.payload.state
            return authorization.handle_error_response(oauth_request, error)
        endpoint = "web.register" if request.args.get("screen_hint") == "signup" else "web.login"
        return redirect(url_for(endpoint, next=next_url))
    if g.current_user.must_change_password:
        flash("继续授权前必须修改临时密码。", "warning")
        return redirect(url_for("web.account", next=safe_next(request.full_path.rstrip("?"))))
    g.current_user._auth_time = g.auth_session.auth_time
    g.current_user._sid = g.auth_session.sid
    oauth_request = authorization.create_oauth2_request(request)
    grant = authorization.get_authorization_grant(oauth_request)
    return authorization.create_authorization_response(
        request=oauth_request,
        grant_user=g.current_user,
        grant=grant,
    )


@web.post("/oauth/token")
def issue_token():
    return authorization.create_token_response()


@web.get("/oauth/userinfo")
@require_oauth("openid")
def userinfo():
    return jsonify(userinfo_payload())


@web.post("/oauth/revoke")
def revoke_token():
    return authorization.create_endpoint_response("revocation")


@web.route("/oauth/logout", methods=["GET", "POST"])
def oauth_logout():
    if request.method == "GET":
        return render_template("logout_all.html")
    if g.current_user is None:
        response = redirect(url_for("web.home"))
        clear_session_cookie(response)
        return response
    require_csrf()
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        account_repository().logout_all(g.current_user.id, ip=client_ip())
    else:
        revoke_user_sessions(g.current_user.id)
        revoke_user_oauth_tokens(g.current_user.id)
        audit("auth.logout_all", target=g.current_user)
    queue_logout(g.current_user, "logout_all")
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") != "d1":
        db.session.commit()
    response = redirect(url_for("web.home"))
    clear_session_cookie(response)
    return response


@web.get("/oauth/backchannel-status")
@admin_required
def backchannel_status():
    if current_app.config.get("ACCOUNTS_DATABASE_BACKEND") == "d1":
        counts = admin_repository().backchannel_counts()
    else:
        counts = dict(
            db.session.execute(
                select(BackchannelJob.status, func.count(BackchannelJob.id)).group_by(
                    BackchannelJob.status
                )
            ).all()
        )
    return jsonify(counts)
