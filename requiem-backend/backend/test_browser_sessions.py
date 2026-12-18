"""Regression coverage for browser session restoration and revocation."""

import time
import unittest
from http.cookies import SimpleCookie

from fastapi import HTTPException, Request, Response
import pyotp
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.app.core.browser_sessions import COOKIE_NAME, require_same_origin
from backend.app.core.security import get_password_hash
from backend.app.db import Base
from backend.app.models import BrowserSession, User
from backend.app.routers.auth import (
    get_current_user,
    login_for_access_token,
    logout_all_sessions,
    logout_browser_session,
    refresh_browser_session,
    verify_2fa_login,
)
from backend.app.schemas import TOTPVerifyLoginRequest


def request(cookie=None, origin=None):
    headers = []
    if cookie:
        headers.append((b"cookie", f"{COOKIE_NAME}={cookie}".encode()))
    if origin:
        headers.append((b"origin", origin.encode()))
    return Request({
        "type": "http", "method": "POST", "scheme": "https",
        "server": ("requiem.test", 443), "path": "/auth/refresh",
        "headers": [(b"host", b"requiem.test"), *headers],
    })


def cookie_value(response):
    cookie = SimpleCookie(response.headers["set-cookie"])
    return cookie[COOKIE_NAME].value


class BrowserSessionTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://")
        Base.metadata.create_all(self.engine)
        self.db = Session(self.engine, expire_on_commit=False)
        self.user = User(email="fixture@example.test", role="viewer", hashed_password=get_password_hash("Fixture!2026"))
        self.db.add(self.user)
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def login(self):
        from types import SimpleNamespace
        response = Response()
        form = SimpleNamespace(username=self.user.email, password="Fixture!2026")
        return login_for_access_token(request(), response, form, self.db), response

    def assert_rejected(self, callback):
        with self.assertRaises(HTTPException) as error:
            callback()
        self.assertEqual(error.exception.status_code, 401)

    def test_refresh_logout_and_bearer_revocation(self):
        original, response = self.login()
        token = cookie_value(response)
        header = response.headers["set-cookie"].lower()
        for attribute in ("httponly", "secure", "samesite=strict", "max-age=14400"):
            self.assertIn(attribute, header)
        self.assertNotIn(token, original.model_dump_json())
        self.assertNotEqual(self.db.query(BrowserSession).one().token_hash, token)
        refreshed = refresh_browser_session(request(token), Response(), self.db)
        self.assertEqual(get_current_user(refreshed.access_token, self.db).id, self.user.id)
        # Another browser tab can refresh using the same cookie.
        self.assertTrue(refresh_browser_session(request(token), Response(), self.db).access_token)
        logout_response = Response()
        logout_browser_session(request(token), logout_response, self.db)
        self.assertIn("Max-Age=0", logout_response.headers["set-cookie"])
        self.assert_rejected(lambda: refresh_browser_session(request(token), Response(), self.db))
        self.assert_rejected(lambda: get_current_user(refreshed.access_token, self.db))

    def test_logout_all_and_expiration_prevent_refresh(self):
        identity, first = self.login()
        _, second = self.login()
        logout_all_sessions(get_current_user(identity.access_token, self.db), self.db)
        for response in (first, second):
            self.assert_rejected(lambda: refresh_browser_session(request(cookie_value(response)), Response(), self.db))

        identity, response = self.login()
        session = self.db.query(BrowserSession).filter_by(token_version=self.user.token_version).one()
        session.expires_at = int(time.time()) - 1
        self.db.commit()
        self.assert_rejected(lambda: refresh_browser_session(request(cookie_value(response)), Response(), self.db))
        self.assert_rejected(lambda: get_current_user(identity.access_token, self.db))

    def test_two_factor_session_starts_after_verification(self):
        self.user.totp_secret = pyotp.random_base32()
        self.user.totp_enabled = True
        self.db.commit()
        pending, response = self.login()
        self.assertTrue(pending.requires_2fa)
        self.assertNotIn("set-cookie", response.headers)
        self.assert_rejected(lambda: refresh_browser_session(request(), Response(), self.db))
        verified = Response()
        body = TOTPVerifyLoginRequest(temp_token=pending.temp_token, code=pyotp.TOTP(self.user.totp_secret).now())
        verify_2fa_login(body, request(), verified, self.db)
        self.assertTrue(refresh_browser_session(request(cookie_value(verified)), Response(), self.db).access_token)

    def test_cookie_routes_require_same_origin(self):
        require_same_origin(request(origin="https://requiem.test"))
        with self.assertRaises(HTTPException) as error:
            require_same_origin(request(origin="https://other.test"))
        self.assertEqual(error.exception.status_code, 403)
