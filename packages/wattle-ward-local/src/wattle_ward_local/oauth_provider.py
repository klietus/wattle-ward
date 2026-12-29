"""OAuth2/OIDC external token verifier trading IdP JWTs, UserInfo tokens, or Auth Codes for OAuthIdentity."""

from __future__ import annotations

import base64
import json
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.auth import OAuthIdentity
from wattle_ward_core.domain.errors import AuthenticationError

_ALLOWED_OIDC_ALGS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"})


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + pad)
    except Exception as exc:
        raise AuthenticationError(f"Malformed base64url segment: {exc}") from exc


def _int_from_b64url(val: str) -> int:
    return int.from_bytes(_b64url_decode(val), byteorder="big")


def _jwk_to_public_key(jwk: dict[str, Any]) -> Any:
    kty = str(jwk.get("kty", ""))
    if kty == "RSA":
        n = _int_from_b64url(str(jwk["n"]))
        e = _int_from_b64url(str(jwk["e"]))
        return rsa.RSAPublicNumbers(e=e, n=n).public_key()
    if kty == "EC":
        crv = str(jwk.get("crv", ""))
        curves = {
            "P-256": ec.SECP256R1(),
            "P-384": ec.SECP384R1(),
            "P-521": ec.SECP521R1(),
        }
        if crv not in curves:
            raise AuthenticationError(f"Unsupported EC curve '{crv}'")
        x = _int_from_b64url(str(jwk["x"]))
        y = _int_from_b64url(str(jwk["y"]))
        return ec.EllipticCurvePublicNumbers(x=x, y=y, curve=curves[crv]).public_key()
    if kty == "OKP" and str(jwk.get("crv", "")) == "Ed25519":
        return Ed25519PublicKey.from_public_bytes(_b64url_decode(str(jwk["x"])))
    raise AuthenticationError(f"Unsupported JWK key type '{kty}'")


def _verify_jws_signature(pub_key: Any, alg: str, signing_input: bytes, sig_bytes: bytes) -> None:
    try:
        if alg in {"RS256", "RS384", "RS512"}:
            if not isinstance(pub_key, rsa.RSAPublicKey):
                raise AuthenticationError("Key type mismatch for RSA algorithm")
            hash_map: dict[str, hashes.HashAlgorithm] = {
                "RS256": hashes.SHA256(),
                "RS384": hashes.SHA384(),
                "RS512": hashes.SHA512(),
            }
            pub_key.verify(sig_bytes, signing_input, padding.PKCS1v15(), hash_map[alg])
            return
        if alg in {"ES256", "ES384", "ES512"}:
            if not isinstance(pub_key, ec.EllipticCurvePublicKey):
                raise AuthenticationError("Key type mismatch for ECDSA algorithm")
            ec_hashes: dict[str, tuple[hashes.HashAlgorithm, int]] = {
                "ES256": (hashes.SHA256(), 32),
                "ES384": (hashes.SHA384(), 48),
                "ES512": (hashes.SHA512(), 66),
            }
            h_alg, coord_len = ec_hashes[alg]
            if len(sig_bytes) != coord_len * 2:
                raise AuthenticationError("Invalid ECDSA raw signature length")
            r = int.from_bytes(sig_bytes[:coord_len], "big")
            s = int.from_bytes(sig_bytes[coord_len:], "big")
            pub_key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(h_alg))
            return
        if alg == "EdDSA":
            if not isinstance(pub_key, Ed25519PublicKey):
                raise AuthenticationError("Key type mismatch for EdDSA algorithm")
            pub_key.verify(sig_bytes, signing_input)
            return
    except InvalidSignature as exc:
        raise AuthenticationError(
            f"External OAuth/OIDC signature verification failed: {exc}"
        ) from exc
    raise AuthenticationError(f"Unsupported OIDC algorithm '{alg}'")


def _extract_groups_and_scopes(claims: dict[str, Any]) -> tuple[list[str], list[str]]:
    groups: list[str] = []
    for key in ("groups", "roles", "cognito:groups", "https://wattle-ward.io/roles"):
        raw = claims.get(key)
        if isinstance(raw, list):
            groups.extend(str(item) for item in raw if str(item).strip())
        elif isinstance(raw, str) and raw.strip():
            groups.extend(part.strip() for part in raw.split(",") if part.strip())

    scopes: list[str] = []
    raw_scope = claims.get("scope") or claims.get("scp")
    if isinstance(raw_scope, str):
        scopes.extend(s for s in raw_scope.split() if s)
    elif isinstance(raw_scope, list):
        scopes.extend(str(s) for s in raw_scope if str(s).strip())
    return sorted(set(groups)), sorted(set(scopes))


class OAuthVerifierConfig(BaseModel):
    """Typed configuration for an external OAuth2/OIDC identity provider."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_name: str = "oidc"
    issuer: str | None = None
    audience: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    authorize_url: str | None = None
    token_url: str | None = None
    userinfo_url: str | None = None
    introspection_url: str | None = None
    jwks_url: str | None = None
    static_jwks: list[dict[str, Any]] = Field(default_factory=list)
    jwks_cache_ttl_s: float = Field(default=600.0, ge=5.0, le=86400.0)
    timeout_s: float = Field(default=5.0, ge=0.2, le=60.0)
    clock_skew_s: int = Field(default=30, ge=0, le=300)
    allow_dev_tokens: bool = False


class HTTPOAuthTokenVerifier:
    """Verifies external OAuth2/OIDC tokens (JWKS JWT, UserInfo, RFC 7662 Introspection, Auth Code + PKCE)."""

    def __init__(
        self,
        config: OAuthVerifierConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._transport = transport
        self._jwks_cache: list[dict[str, Any]] = list(config.static_jwks)
        self._jwks_fetched_at: float = time.monotonic() if config.static_jwks else 0.0

    @property
    def provider_name(self) -> str:
        return self._config.provider_name

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._config.timeout_s, transport=self._transport)

    def build_authorize_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str | None = None,
        scope: str = "openid profile email",
    ) -> str:
        if not self._config.authorize_url or not self._config.client_id:
            raise AuthenticationError(
                "OAuth authorize URL requires WATTLE_OAUTH_AUTHORIZE_URL and WATTLE_OAUTH_CLIENT_ID"
            )
        params: dict[str, str] = {
            "response_type": "code",
            "client_id": self._config.client_id,
            "redirect_uri": redirect_uri,
            "scope": scope,
            "state": state,
        }
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        return f"{self._config.authorize_url}?{urlencode(params)}"

    async def _get_jwks(self, *, force_refresh: bool = False) -> list[dict[str, Any]]:
        now_m = time.monotonic()
        if (
            not force_refresh
            and self._jwks_cache
            and (
                not self._config.jwks_url
                or (now_m - self._jwks_fetched_at) < self._config.jwks_cache_ttl_s
            )
        ):
            return self._jwks_cache

        if not self._config.jwks_url:
            return self._jwks_cache

        async with self._client() as client:
            resp = await client.get(self._config.jwks_url)
        if resp.status_code != 200:
            raise AuthenticationError(
                f"Failed to fetch OAuth JWKS from '{self._config.jwks_url}' (HTTP {resp.status_code})"
            )
        data = resp.json()
        keys = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(keys, list):
            raise AuthenticationError("OAuth JWKS response missing 'keys' array")
        self._jwks_cache = [dict(k) for k in keys if isinstance(k, dict)]
        self._jwks_fetched_at = time.monotonic()
        return self._jwks_cache

    async def _verify_oidc_jwt(self, token: str) -> OAuthIdentity:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("External OIDC token is not a 3-part JWS")
        hdr_b64, body_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(hdr_b64).decode("utf-8"))
            claims = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError(f"Malformed external OIDC JWT: {exc}") from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AuthenticationError("External OIDC JWT header and payload must be JSON objects")

        alg = str(header.get("alg", ""))
        if alg.lower() == "none" or alg not in _ALLOWED_OIDC_ALGS:
            raise AuthenticationError(f"External OIDC algorithm '{alg}' is not permitted")

        kid = header.get("kid")
        jwks = await self._get_jwks()
        jwk = next((k for k in jwks if kid is None or k.get("kid") == kid), None)
        if jwk is None and self._config.jwks_url:
            jwks = await self._get_jwks(force_refresh=True)
            jwk = next((k for k in jwks if kid is None or k.get("kid") == kid), None)
        if jwk is None:
            raise AuthenticationError(f"No matching OAuth JWKS key found for kid '{kid}'")

        pub_key = _jwk_to_public_key(jwk)
        _verify_jws_signature(
            pub_key, alg, f"{hdr_b64}.{body_b64}".encode("ascii"), _b64url_decode(sig_b64)
        )

        now_ts = int(datetime.now(UTC).timestamp())
        exp = claims.get("exp")
        if exp is None or int(exp) + self._config.clock_skew_s < now_ts:
            raise AuthenticationError("External OIDC token is expired or missing 'exp'")
        nbf = claims.get("nbf")
        if nbf is not None and int(nbf) - self._config.clock_skew_s > now_ts:
            raise AuthenticationError("External OIDC token is not yet valid ('nbf')")

        if self._config.issuer and claims.get("iss") != self._config.issuer:
            raise AuthenticationError(f"External OIDC issuer mismatch: '{claims.get('iss')}'")
        if self._config.audience:
            aud = claims.get("aud")
            aud_list = [str(a) for a in aud] if isinstance(aud, list) else [str(aud)]
            if self._config.audience not in aud_list:
                raise AuthenticationError("External OIDC audience mismatch")

        subject = str(claims.get("sub") or "").strip()
        if not subject:
            raise AuthenticationError("External OIDC token missing 'sub' claim")
        groups, scopes = _extract_groups_and_scopes(claims)
        return OAuthIdentity(
            provider=self._config.provider_name,
            subject=subject,
            email=str(claims["email"]) if claims.get("email") else None,
            name=str(claims["name"]) if claims.get("name") else None,
            groups=groups,
            scopes=scopes,
            raw_claims=claims,
        )

    async def _verify_via_userinfo(self, token: str) -> OAuthIdentity:
        assert self._config.userinfo_url is not None
        async with self._client() as client:
            resp = await client.get(
                self._config.userinfo_url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
        if resp.status_code != 200:
            raise AuthenticationError(
                f"OAuth UserInfo verification rejected token (HTTP {resp.status_code})"
            )
        claims = resp.json()
        if not isinstance(claims, dict):
            raise AuthenticationError("OAuth UserInfo response must be a JSON object")
        subject = str(claims.get("sub") or claims.get("id") or claims.get("login") or "").strip()
        if not subject:
            raise AuthenticationError("OAuth UserInfo response missing subject identifier")
        groups, scopes = _extract_groups_and_scopes(claims)
        return OAuthIdentity(
            provider=self._config.provider_name,
            subject=subject,
            email=str(claims["email"]) if claims.get("email") else None,
            name=str(claims["name"]) if claims.get("name") else None,
            groups=groups,
            scopes=scopes,
            raw_claims=claims,
        )

    async def _verify_via_introspection(self, token: str) -> OAuthIdentity:
        assert self._config.introspection_url is not None
        data: dict[str, str] = {"token": token}
        if self._config.client_id:
            data["client_id"] = self._config.client_id
        if self._config.client_secret:
            data["client_secret"] = self._config.client_secret
        async with self._client() as client:
            resp = await client.post(self._config.introspection_url, data=data)
        if resp.status_code != 200:
            raise AuthenticationError(f"OAuth token introspection failed (HTTP {resp.status_code})")
        claims = resp.json()
        if not isinstance(claims, dict) or not claims.get("active"):
            raise AuthenticationError("OAuth token is not active according to introspection")
        subject = str(claims.get("sub") or claims.get("username") or "").strip()
        if not subject:
            raise AuthenticationError("OAuth introspection response missing 'sub'")
        groups, scopes = _extract_groups_and_scopes(claims)
        return OAuthIdentity(
            provider=self._config.provider_name,
            subject=subject,
            email=str(claims["email"]) if claims.get("email") else None,
            name=str(claims["username"]) if claims.get("username") else None,
            groups=groups,
            scopes=scopes,
            raw_claims=claims,
        )

    def _verify_dev_token(self, token: str) -> OAuthIdentity:
        # Format strictly for explicit WATTLE_ENV=dev local development:
        #   dev-oauth:<subject>[:<group1,group2>]
        if not token.startswith("dev-oauth:"):
            raise AuthenticationError("Invalid dev OAuth token format")
        parts = token.split(":", 2)
        subject = parts[1].strip() if len(parts) > 1 else ""
        if not subject:
            raise AuthenticationError("Dev OAuth token missing subject")
        groups = [g.strip() for g in parts[2].split(",") if g.strip()] if len(parts) > 2 else []
        return OAuthIdentity(
            provider="dev-oauth",
            subject=subject,
            email=subject if "@" in subject else None,
            groups=groups,
            scopes=[],
        )

    async def verify_oauth_token(
        self,
        token: str,
        *,
        token_hint: str = "access_token",
    ) -> OAuthIdentity:
        if not token or not token.strip():
            raise AuthenticationError("OAuth token must not be empty")
        cleaned = token.strip()

        if self._config.allow_dev_tokens and cleaned.startswith("dev-oauth:"):
            return self._verify_dev_token(cleaned)

        is_jwt_shape = len(cleaned.split(".")) == 3
        if is_jwt_shape and (self._config.jwks_url or self._config.static_jwks):
            return await self._verify_oidc_jwt(cleaned)
        if token_hint == "access_token" and self._config.introspection_url:
            return await self._verify_via_introspection(cleaned)
        if self._config.userinfo_url:
            return await self._verify_via_userinfo(cleaned)
        if self._config.jwks_url or self._config.static_jwks:
            return await self._verify_oidc_jwt(cleaned)
        raise AuthenticationError(
            "OAuth verifier is not configured (set WATTLE_OAUTH_JWKS_URL, "
            "WATTLE_OAUTH_USERINFO_URL, or WATTLE_OAUTH_INTROSPECTION_URL)"
        )

    async def exchange_authorization_code(
        self,
        *,
        code: str,
        redirect_uri: str,
        code_verifier: str | None = None,
    ) -> OAuthIdentity:
        if not self._config.token_url or not self._config.client_id:
            raise AuthenticationError(
                "Authorization code exchange requires WATTLE_OAUTH_TOKEN_URL and WATTLE_OAUTH_CLIENT_ID"
            )
        form: dict[str, str] = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self._config.client_id,
        }
        if self._config.client_secret:
            form["client_secret"] = self._config.client_secret
        if code_verifier:
            form["code_verifier"] = code_verifier

        async with self._client() as client:
            resp = await client.post(
                self._config.token_url,
                data=form,
                headers={"Accept": "application/json"},
            )
        if resp.status_code != 200:
            raise AuthenticationError(
                f"OAuth provider rejected authorization code exchange (HTTP {resp.status_code})"
            )
        token_resp = resp.json()
        if not isinstance(token_resp, dict):
            raise AuthenticationError("OAuth token endpoint returned non-JSON object")
        id_token = token_resp.get("id_token")
        access_token = token_resp.get("access_token")
        if (
            isinstance(id_token, str)
            and id_token
            and (self._config.jwks_url or self._config.static_jwks)
        ):
            return await self.verify_oauth_token(id_token, token_hint="id_token")
        if isinstance(access_token, str) and access_token:
            return await self.verify_oauth_token(access_token, token_hint="access_token")
        raise AuthenticationError(
            "OAuth token response contained neither 'id_token' nor 'access_token'"
        )
