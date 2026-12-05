"""OIDC Authorization Code + PKCE (S256) + JWKS verification service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlparse

import httpx
import jwt
from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.sessions import should_use_secure_cookie
from app.config import SecretBox, Settings
from app.db.database import utcnow
from app.db.models import OidcProvider, User

logger = logging.getLogger(__name__)
OIDC_TX_COOKIE_NAME = "avahi_ui_oidc_tx"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, S256 code_challenge)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, _b64url(digest)


def validate_issuer_url(issuer_url: str) -> str:
    """Validate issuer URL uses HTTPS (or localhost/127.0.0.1 for local testing)."""
    cleaned = issuer_url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme == "https":
        if not parsed.netloc:
            raise ValueError("OIDC issuer URL must include a host.")
        return cleaned
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return cleaned
    raise ValueError("OIDC issuer URL must use https:// (http:// is allowed only for localhost).")


@dataclass
class OidcUserResult:
    user: User
    groups: list[str]
    subject: str


class OidcError(Exception):
    """Raised when OIDC configuration, discovery, token exchange, or verification fails."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class OidcService:
    """Handles OIDC discovery, PKCE transactions, JWKS validation, and user mapping."""

    def __init__(
        self,
        secret_box: SecretBox,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.secret_box = secret_box
        self._transport = transport
        self._discovery_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._jwks_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._consumed_states: deque[str] = deque(maxlen=1000)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=10.0, transport=self._transport)

    async def get_provider(self, db: AsyncSession) -> OidcProvider | None:
        res = await db.execute(select(OidcProvider).order_by(OidcProvider.id.asc()))
        return res.scalar_one_or_none()

    async def fetch_discovery(
        self, issuer_url: str, *, force_refresh: bool = False
    ) -> dict[str, Any]:
        normalized = validate_issuer_url(issuer_url)
        now = time.monotonic()
        cached = self._discovery_cache.get(normalized)
        if not force_refresh and cached and (now - cached[0]) < 3600:
            return cached[1]

        well_known = f"{normalized}/.well-known/openid-configuration"
        try:
            async with self._client() as client:
                resp = await client.get(well_known)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise OidcError(f"OIDC discovery failed: {exc}", status_code=502) from exc

        for required in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
            if not data.get(required):
                raise OidcError(
                    f"OIDC discovery document missing required field: {required}",
                    status_code=502,
                )
        self._discovery_cache[normalized] = (now, data)
        return data

    async def fetch_jwks(self, jwks_uri: str, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        cached = self._jwks_cache.get(jwks_uri)
        if not force_refresh and cached and (now - cached[0]) < 3600:
            return cached[1]

        try:
            async with self._client() as client:
                resp = await client.get(jwks_uri)
                resp.raise_for_status()
                jwks = resp.json()
        except Exception as exc:
            raise OidcError(f"Failed to fetch OIDC JWKS: {exc}", status_code=502) from exc

        if not isinstance(jwks.get("keys"), list):
            raise OidcError("OIDC JWKS response missing 'keys' list.", status_code=502)
        self._jwks_cache[jwks_uri] = (now, jwks)
        return jwks

    async def start_login(
        self,
        provider: OidcProvider,
        redirect_uri: str,
        request: Request,
        response: Response,
        settings: Settings,
    ) -> str:
        if not provider.enabled or not provider.issuer_url or not provider.client_id:
            raise OidcError("OIDC login is not enabled or configured.", status_code=400)

        discovery = await self.fetch_discovery(provider.issuer_url)
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        code_verifier, code_challenge = generate_pkce_pair()

        tx_payload = {
            "state": state,
            "nonce": nonce,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "exp": int(time.time()) + 600,
        }
        sealed = self.secret_box.encrypt(json.dumps(tx_payload))
        response.set_cookie(
            key=OIDC_TX_COOKIE_NAME,
            value=sealed,
            httponly=True,
            samesite="lax",
            secure=should_use_secure_cookie(request, settings),
            max_age=600,
            path="/",
        )

        params = {
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": redirect_uri,
            "scope": provider.scopes or "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        sep = "&" if "?" in discovery["authorization_endpoint"] else "?"
        return f"{discovery['authorization_endpoint']}{sep}{urlencode(params)}"

    def _decrypt_client_secret(self, provider: OidcProvider) -> str | None:
        if not provider.client_secret_enc:
            return None
        return self.secret_box.decrypt(provider.client_secret_enc)

    def _select_jwk(self, jwks: dict[str, Any], header: dict[str, Any]) -> jwt.PyJWK | None:
        kid = header.get("kid")
        alg = header.get("alg")
        keys = jwks.get("keys", [])
        for raw_key in keys:
            if kid and raw_key.get("kid") != kid:
                continue
            if raw_key.get("use") and raw_key.get("use") != "sig":
                continue
            if alg and raw_key.get("alg") and raw_key.get("alg") != alg:
                continue
            return jwt.PyJWK.from_dict(raw_key)
        return None

    async def _verify_id_token(
        self,
        id_token: str,
        provider: OidcProvider,
        discovery: dict[str, Any],
        expected_nonce: str,
    ) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise OidcError(f"Invalid ID token header: {exc}", status_code=401) from exc

        alg = header.get("alg") or "RS256"
        if alg == "none" or alg.startswith("HS"):
            raise OidcError(f"Unsupported ID token signing algorithm: {alg}", status_code=401)

        jwks = await self.fetch_jwks(discovery["jwks_uri"])
        jwk = self._select_jwk(jwks, header)
        if jwk is None:
            jwks = await self.fetch_jwks(discovery["jwks_uri"], force_refresh=True)
            jwk = self._select_jwk(jwks, header)
        if jwk is None:
            raise OidcError("No matching signing key found in OIDC JWKS.", status_code=401)

        try:
            claims = jwt.decode(
                id_token,
                jwk.key,
                algorithms=[alg],
                audience=provider.client_id,
                issuer=discovery["issuer"],
                options={"require": ["exp", "sub", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"ID token verification failed: {exc}", status_code=401) from exc

        token_nonce = claims.get("nonce")
        if not token_nonce or not hmac.compare_digest(str(token_nonce), expected_nonce):
            raise OidcError("OIDC nonce verification failed.", status_code=401)
        return claims

    def _resolve_role(
        self, provider: OidcProvider, claims: dict[str, Any]
    ) -> tuple[str, list[str]]:
        raw_groups = claims.get(provider.groups_claim)
        if isinstance(raw_groups, list):
            groups = [str(g) for g in raw_groups]
        elif isinstance(raw_groups, str):
            groups = [g.strip() for g in raw_groups.split(",") if g.strip()]
        else:
            groups = []

        admin_groups = set(provider.admin_groups_json or [])
        viewer_groups = set(provider.viewer_groups_json or [])
        group_set = set(groups)

        if admin_groups and (group_set & admin_groups):
            return "admin", groups
        if viewer_groups and (group_set & viewer_groups):
            return "viewer", groups
        if not admin_groups and not viewer_groups:
            return "viewer", groups
        raise OidcError(
            "Your OIDC account does not belong to an authorized role group.",
            status_code=403,
        )

    async def handle_callback(
        self,
        db: AsyncSession,
        provider: OidcProvider,
        code: str,
        state: str,
        request: Request,
        response: Response,
    ) -> OidcUserResult:
        raw_cookie = request.cookies.get(OIDC_TX_COOKIE_NAME)
        response.delete_cookie(key=OIDC_TX_COOKIE_NAME, path="/")
        if not raw_cookie:
            raise OidcError("Missing or expired OIDC login transaction cookie.", status_code=400)

        try:
            tx = json.loads(self.secret_box.decrypt(raw_cookie))
        except Exception as exc:
            raise OidcError("Invalid OIDC transaction cookie.", status_code=400) from exc

        if int(tx.get("exp", 0)) < int(time.time()):
            raise OidcError("OIDC login session expired; please try again.", status_code=400)

        expected_state = str(tx.get("state", ""))
        if not expected_state or not hmac.compare_digest(expected_state, state):
            raise OidcError("OIDC state mismatch.", status_code=400)

        if expected_state in self._consumed_states:
            raise OidcError("OIDC callback state already consumed.", status_code=400)
        self._consumed_states.append(expected_state)

        discovery = await self.fetch_discovery(provider.issuer_url)
        client_secret = self._decrypt_client_secret(provider)

        token_form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": str(tx["redirect_uri"]),
            "client_id": provider.client_id,
            "code_verifier": str(tx["code_verifier"]),
        }
        if client_secret:
            token_form["client_secret"] = client_secret

        try:
            async with self._client() as client:
                token_resp = await client.post(discovery["token_endpoint"], data=token_form)
                token_resp.raise_for_status()
                token_data = token_resp.json()
        except Exception as exc:
            raise OidcError(f"OIDC token exchange failed: {exc}", status_code=502) from exc

        id_token = token_data.get("id_token")
        if not id_token:
            raise OidcError("OIDC token response did not contain an id_token.", status_code=502)

        claims = await self._verify_id_token(id_token, provider, discovery, str(tx["nonce"]))

        if provider.groups_claim not in claims and discovery.get("userinfo_endpoint"):
            access_token = token_data.get("access_token")
            if access_token:
                try:
                    async with self._client() as client:
                        ui_resp = await client.get(
                            discovery["userinfo_endpoint"],
                            headers={"Authorization": f"Bearer {access_token}"},
                        )
                        if ui_resp.status_code == 200:
                            ui_claims = ui_resp.json()
                            if isinstance(ui_claims, dict):
                                for k, v in ui_claims.items():
                                    claims.setdefault(k, v)
                except Exception as exc:
                    logger.debug("Optional OIDC UserInfo fetch skipped: %s", exc)

        subject = str(claims["sub"])
        role, groups = self._resolve_role(provider, claims)

        res = await db.execute(
            select(User).where(User.auth_source == "oidc", User.oidc_subject == subject)
        )
        user = res.scalar_one_or_none()
        email = claims.get("email")

        if user is None:
            if not provider.auto_provision:
                raise OidcError(
                    "User auto-provisioning is disabled and no matching OIDC user exists.",
                    status_code=403,
                )
            base_username = (
                str(claims.get("preferred_username") or claims.get("email") or f"oidc-{subject}")
                .strip()
                .lower()[:100]
            )
            username = base_username
            suffix = 1
            while (
                await db.execute(select(User.id).where(User.username == username))
            ).scalar_one_or_none() is not None:
                suffix += 1
                username = f"{base_username}-{suffix}"

            user = User(
                username=username,
                email=str(email) if email else None,
                password_hash=None,
                role=role,
                auth_source="oidc",
                oidc_subject=subject,
                is_active=True,
            )
            db.add(user)
            await db.flush()
        else:
            if not user.is_active:
                raise OidcError("This user account has been disabled.", status_code=403)
            user.role = role
            if email:
                user.email = str(email)

        if role == "admin":
            provider.verified_admin_login_at = utcnow()

        await db.commit()
        await db.refresh(user)
        return OidcUserResult(user=user, groups=groups, subject=subject)
