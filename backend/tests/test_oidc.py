"""Tests for OIDC discovery, PKCE S256, JWKS signature verification, encryption, and RBAC."""

from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app
from tests.conftest import make_test_secret


def _b64uint(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class _MockIdp:
    """In-memory mock OIDC Identity Provider with dynamically generated RSA keys."""

    def __init__(self, issuer: str, client_id: str, client_secret: str) -> None:
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_numbers = self.private_key.public_key().public_numbers()
        self.kid = "test-kid-1"
        self.pending_codes: dict[str, dict[str, Any]] = {}
        self.user_groups: list[str] = ["avahi-admins"]
        self.subject = "oidc-user-42"

    def jwks(self) -> dict[str, Any]:
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": _b64uint(self.public_numbers.n),
                    "e": _b64uint(self.public_numbers.e),
                }
            ]
        }

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url == f"{self.issuer}/.well-known/openid-configuration":
                return httpx.Response(
                    200,
                    json={
                        "issuer": self.issuer,
                        "authorization_endpoint": f"{self.issuer}/authorize",
                        "token_endpoint": f"{self.issuer}/token",
                        "jwks_uri": f"{self.issuer}/jwks",
                        "userinfo_endpoint": f"{self.issuer}/userinfo",
                        "scopes_supported": ["openid", "profile", "email", "groups"],
                    },
                )
            if url == f"{self.issuer}/jwks":
                return httpx.Response(200, json=self.jwks())
            if url == f"{self.issuer}/token":
                body = parse_qs(request.content.decode("utf-8"))
                code = body.get("code", [""])[0]
                code_verifier = body.get("code_verifier", [""])[0]
                client_secret = body.get("client_secret", [""])[0]
                tx = self.pending_codes.pop(code, None)
                if not tx or client_secret != self.client_secret:
                    return httpx.Response(400, json={"error": "invalid_grant"})
                expected_challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
                    .rstrip(b"=")
                    .decode("ascii")
                )
                if expected_challenge != tx["code_challenge"]:
                    return httpx.Response(400, json={"error": "pkce_mismatch"})

                now = int(time.time())
                id_token = jwt.encode(
                    {
                        "iss": self.issuer,
                        "sub": self.subject,
                        "aud": self.client_id,
                        "iat": now,
                        "exp": now + 300,
                        "nonce": tx["nonce"],
                        "preferred_username": "alice.oidc",
                        "email": "alice@example.internal",
                        "groups": self.user_groups,
                    },
                    self.private_key,
                    algorithm="RS256",
                    headers={"kid": self.kid},
                )
                return httpx.Response(
                    200,
                    json={
                        "access_token": "mock-access-tok",
                        "id_token": id_token,
                        "token_type": "Bearer",
                    },
                )
            return httpx.Response(404, json={"error": "not_found"})

        return httpx.MockTransport(handler)


async def test_oidc_pkce_flow_encrypted_secret_and_local_disable_guard(
    test_settings: Settings,
) -> None:
    idp_secret = make_test_secret("OidcSecret")
    idp = _MockIdp(
        issuer="https://idp.example.internal/oidc",
        client_id="avahi-ui-client",
        client_secret=idp_secret,
    )
    app = create_app(test_settings, oidc_transport=idp.transport())

    async with app.router.lifespan_context(app):
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as ac:
            # Bootstrap initial local admin
            tok_path = test_settings.config_dir / "bootstrap.token"
            boot_tok = tok_path.read_text(encoding="utf-8").strip()
            admin_pw = make_test_secret("Admin")
            setup = await ac.post(
                "/api/v1/auth/setup",
                json={"bootstrap_token": boot_tok, "username": "admin", "password": admin_pw},
            )
            assert setup.status_code == 200
            csrf = setup.json()["csrf_token"]

            # Test Discovery endpoint
            disc = await ac.post(
                "/api/v1/settings/oidc/test-discovery",
                headers={"X-CSRF-Token": csrf},
                json={"issuer_url": idp.issuer},
            )
            assert disc.status_code == 200
            assert disc.json()["jwks_uri"] == f"{idp.issuer}/jwks"

            # Guard blocks disable_local_login before any verified OIDC admin login
            blocked_disable = await ac.put(
                "/api/v1/settings/oidc",
                headers={"X-CSRF-Token": csrf},
                json={
                    "enabled": True,
                    "display_name": "Authentik",
                    "issuer_url": idp.issuer,
                    "client_id": idp.client_id,
                    "client_secret": idp_secret,
                    "admin_groups": ["avahi-admins"],
                    "viewer_groups": ["avahi-viewers"],
                    "disable_local_login": True,
                },
            )
            assert blocked_disable.status_code == 400

            # Save OIDC config normally
            save_oidc = await ac.put(
                "/api/v1/settings/oidc",
                headers={"X-CSRF-Token": csrf},
                json={
                    "enabled": True,
                    "display_name": "Authentik",
                    "issuer_url": idp.issuer,
                    "client_id": idp.client_id,
                    "client_secret": idp_secret,
                    "admin_groups": ["avahi-admins"],
                    "viewer_groups": ["avahi-viewers"],
                    "disable_local_login": False,
                },
            )
            assert save_oidc.status_code == 200
            body = save_oidc.json()
            assert body["has_client_secret"] is True
            assert idp_secret not in json.dumps(body)

            # GET never returns plaintext secret
            get_oidc = await ac.get("/api/v1/settings/oidc")
            assert get_oidc.status_code == 200
            assert idp_secret not in get_oidc.text

            # Start OIDC login via fresh client
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://testserver"
            ) as oidc_ac:
                start = await oidc_ac.get("/api/v1/auth/oidc/login", follow_redirects=False)
                assert start.status_code == 302
                loc = start.headers["location"]
                parsed = urlparse(loc)
                qs = parse_qs(parsed.query)
                assert qs["code_challenge_method"] == ["S256"]
                state = qs["state"][0]
                nonce = qs["nonce"][0]
                code = "auth-code-123"
                idp.pending_codes[code] = {
                    "nonce": nonce,
                    "code_challenge": qs["code_challenge"][0],
                }

                # Callback completes PKCE + JWKS verification and provisions admin user
                cb = await oidc_ac.get(
                    f"/api/v1/auth/oidc/callback?code={code}&state={state}&format=json"
                )
                assert cb.status_code == 200, cb.text
                cb_data = cb.json()
                assert cb_data["user"]["username"] == "alice.oidc"
                assert cb_data["user"]["role"] == "admin"
                assert cb_data["user"]["auth_source"] == "oidc"

                # Replay of same callback state/cookie fails
                replay = await oidc_ac.get(
                    f"/api/v1/auth/oidc/callback?code={code}&state={state}&format=json"
                )
                assert replay.status_code == 400

            # Now disable_local_login is allowed because an OIDC admin login was verified
            enable_sso_only = await ac.put(
                "/api/v1/settings/oidc",
                headers={"X-CSRF-Token": csrf},
                json={
                    "enabled": True,
                    "display_name": "Authentik",
                    "issuer_url": idp.issuer,
                    "client_id": idp.client_id,
                    "admin_groups": ["avahi-admins"],
                    "viewer_groups": ["avahi-viewers"],
                    "disable_local_login": True,
                },
            )
            assert enable_sso_only.status_code == 200
            assert enable_sso_only.json()["disable_local_login"] is True
