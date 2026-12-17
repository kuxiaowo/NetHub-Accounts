from html import escape

from flask import Response, current_app

from .models import User


def avatar_url(user: User) -> str:
    return f"{current_app.config['OIDC_ISSUER']}/avatars/{user.sub}"


def avatar_response(user: User) -> Response:
    initial = next((item for item in user.nickname.strip() if not item.isspace()), "?").upper()
    color = "#3157d5"
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">'
        f'<rect width="512" height="512" fill="{color}"/>'
        '<text x="256" y="276" text-anchor="middle" dominant-baseline="middle" '
        'font-family="system-ui,sans-serif" font-size="220" font-weight="700" fill="white">'
        f"{escape(initial)}</text></svg>"
    )
    return Response(svg.encode("utf-8"), content_type="image/svg+xml; charset=utf-8")
