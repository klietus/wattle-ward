"""Ed25519SystemTokenService — asymmetric EdDSA System JWT issuer, verifier, rotation & SQLite revocation."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import uuid6
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import ValidationError
from wattle_ward_core.domain.auth import (
    AuthPrincipal,
    JWKSDocument,
    JWKSKey,
    Permission,
    Role,
    SystemJWTClaims,
    TokenPair,
)
from wattle_ward_core.domain.errors import AuthenticationError

from wattle_ward_local.sqlite_store import SharedSQLiteDatabase

_ALLOWED_ALGORITHMS = frozenset({"EdDSA"})


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(segment + padding)
    except Exception as exc:
        raise AuthenticationError(f"Malformed base64url JWT segment: {exc}") from exc


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


class Ed25519SystemTokenService:
    """Asymmetric EdDSA (Ed25519) System JWT service with key rotation, refresh rotation, and SQLite JTI revocation."""

    def __init__(
        self,
        db: SharedSQLiteDatabase,
        *,
        issuer: str = "wattle-ward",
        audience: str = "wattle-ward-api",
        access_ttl_seconds: int = 900,
        refresh_ttl_seconds: int = 604_800,
        clock_skew_seconds: int = 30,
        key_path: Path | None = None,
        initial_private_key: Ed25519PrivateKey | None = None,  # gitleaks:allow
    ) -> None:
        self._db = db
        self._issuer = issuer
        self._audience = audience
        self._access_ttl_s = max(60, min(access_ttl_seconds, 3600))
        self._refresh_ttl_s = max(300, refresh_ttl_seconds)
        self._clock_skew_s = max(0, clock_skew_seconds)
        self._key_path = key_path
        self._lock = asyncio.Lock()

        priv = initial_private_key or self._load_or_generate_key(key_path)
        initial_kid = f"ww-ed25519-{uuid6.uuid7().hex[-12:]}"
        self._active_kid: str = initial_kid
        self._private_keys: dict[str, Ed25519PrivateKey] = {initial_kid: priv}
        self._public_keys: dict[str, Ed25519PublicKey] = {initial_kid: priv.public_key()}

    @staticmethod
    def _load_or_generate_key(key_path: Path | None) -> Ed25519PrivateKey:
        if key_path is not None and key_path.is_file():
            loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            if not isinstance(loaded, Ed25519PrivateKey):
                raise AuthenticationError("Configured JWT signing key must be an Ed25519 key")
            return loaded
        generated = Ed25519PrivateKey.generate()
        if key_path is not None:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            pem = generated.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            key_path.write_bytes(pem)
            key_path.chmod(0o600)
        return generated

    async def initialize(self) -> None:
        conn = await self._db.connect()
        await conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS auth_revoked_jtis (
                jti TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                revoked_at TEXT NOT NULL,
                expires_at TEXT
            );
            CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
                jti TEXT PRIMARY KEY,
                family_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_auth_refresh_family
                ON auth_refresh_tokens(family_id);
            """
        )
        await conn.commit()

    async def close(self) -> None:
        await self._db.close()

    def _sign_claims(self, claims: SystemJWTClaims) -> str:
        header = {"alg": "EdDSA", "typ": "JWT", "kid": self._active_kid}
        header_b64 = _b64url_encode(
            json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        payload_dict = claims.model_dump(mode="json", exclude_none=True)
        payload_b64 = _b64url_encode(
            json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = self._private_keys[self._active_kid].sign(signing_input)
        return f"{header_b64}.{payload_b64}.{_b64url_encode(signature)}"

    def _verify_raw_jwt(
        self,
        token: str,
        *,
        expected_type: str,
        now: datetime | None = None,
    ) -> SystemJWTClaims:
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthenticationError("Invalid JWT structure; expected 3 compact segments")
        header_b64, payload_b64, sig_b64 = parts

        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        except Exception as exc:
            raise AuthenticationError(f"Malformed JWT header: {exc}") from exc
        if not isinstance(header, dict):
            raise AuthenticationError("JWT header must be a JSON object")

        alg = str(header.get("alg", ""))
        if alg.lower() == "none" or alg not in _ALLOWED_ALGORITHMS:
            raise AuthenticationError(f"JWT algorithm '{alg}' is not permitted")
        if header.get("typ") != "JWT":
            raise AuthenticationError("JWT header 'typ' must be 'JWT'")
        kid = str(header.get("kid", ""))
        pub_key = self._public_keys.get(kid)
        if pub_key is None:
            raise AuthenticationError(f"Unknown JWT signing key id '{kid}'")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig_bytes = _b64url_decode(sig_b64)
        try:
            pub_key.verify(sig_bytes, signing_input)
        except InvalidSignature as exc:
            raise AuthenticationError("Invalid JWT EdDSA signature") from exc

        try:
            raw_payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            claims = SystemJWTClaims.model_validate(raw_payload)
        except (ValueError, ValidationError) as exc:
            raise AuthenticationError(f"Invalid JWT claims: {exc}") from exc

        if claims.iss != self._issuer:
            raise AuthenticationError(f"Invalid JWT issuer '{claims.iss}'")
        if claims.aud != self._audience:
            raise AuthenticationError(f"Invalid JWT audience '{claims.aud}'")
        if not claims.sub:
            raise AuthenticationError("Missing JWT subject claim")
        if claims.token_type != expected_type:
            raise AuthenticationError(
                f"Expected '{expected_type}' JWT, received '{claims.token_type}'"
            )

        current_ts = int((now or datetime.now(UTC)).astimezone(UTC).timestamp())
        if claims.exp + self._clock_skew_s < current_ts:
            raise AuthenticationError("JWT has expired")
        if claims.nbf - self._clock_skew_s > current_ts:
            raise AuthenticationError("JWT is not yet valid (nbf)")

        return claims

    async def issue_token_pair(
        self,
        *,
        subject: str,
        roles: list[Role],
        permissions: list[Permission],
        idp: str = "oauth",
        email: str | None = None,
        now: datetime | None = None,
        family_id: str | None = None,
    ) -> TokenPair:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        iat = int(current.timestamp())
        fam = family_id or f"fam-{uuid6.uuid7()}"

        access_claims = SystemJWTClaims(
            iss=self._issuer,
            sub=subject,
            aud=self._audience,
            exp=iat + self._access_ttl_s,
            iat=iat,
            nbf=iat,
            token_type="access",
            roles=list(roles),
            permissions=list(permissions),
            idp=idp,
            email=email,
            family_id=fam,
        )
        refresh_claims = SystemJWTClaims(
            iss=self._issuer,
            sub=subject,
            aud=self._audience,
            exp=iat + self._refresh_ttl_s,
            iat=iat,
            nbf=iat,
            token_type="refresh",
            roles=list(roles),
            permissions=list(permissions),
            idp=idp,
            email=email,
            family_id=fam,
        )

        access_jwt = self._sign_claims(access_claims)
        refresh_jwt = self._sign_claims(refresh_claims)

        async with self._lock:
            conn = await self._db.connect()
            await conn.execute(
                """
                INSERT INTO auth_refresh_tokens (
                    jti, family_id, subject, consumed, revoked, issued_at, expires_at
                ) VALUES (?, ?, ?, 0, 0, ?, ?)
                """,
                (
                    refresh_claims.jti,
                    fam,
                    subject,
                    _iso(current),
                    _iso(current + timedelta(seconds=self._refresh_ttl_s)),
                ),
            )
            await conn.commit()

        return TokenPair(
            access_token=access_jwt,
            expires_in=self._access_ttl_s,
            refresh_token=refresh_jwt,
            refresh_expires_in=self._refresh_ttl_s,
            jti=access_claims.jti,
            scope=" ".join(p.value for p in permissions),
            roles=list(roles),
            permissions=list(permissions),
            issued_at=current,
        )

    async def verify_access_token(
        self,
        token: str,
        *,
        now: datetime | None = None,
    ) -> AuthPrincipal:
        claims = self._verify_raw_jwt(token, expected_type="access", now=now)
        if await self.is_revoked(claims.jti):
            raise AuthenticationError(f"JWT '{claims.jti}' has been revoked")
        return AuthPrincipal(
            sub=claims.sub,
            email=claims.email,
            idp=claims.idp,
            jti=claims.jti,
            roles=list(claims.roles),
            permissions=list(claims.permissions),
            expires_at=datetime.fromtimestamp(claims.exp, tz=UTC),
        )

    async def refresh_token_pair(
        self,
        refresh_token: str,
        *,
        now: datetime | None = None,
    ) -> TokenPair:
        claims = self._verify_raw_jwt(refresh_token, expected_type="refresh", now=now)
        if await self.is_revoked(claims.jti):
            raise AuthenticationError("Refresh token has been revoked")

        current = (now or datetime.now(UTC)).astimezone(UTC)
        async with self._lock:
            conn = await self._db.connect()
            async with conn.execute(
                "SELECT family_id, consumed, revoked FROM auth_refresh_tokens WHERE jti = ?",
                (claims.jti,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                raise AuthenticationError("Unknown refresh token")
            family_id = str(row["family_id"])
            if int(row["revoked"]) == 1:
                raise AuthenticationError("Refresh token family has been revoked")
            if int(row["consumed"]) == 1:
                # Replay of a previously rotated refresh token -> revoke entire token family!
                await conn.execute(
                    "UPDATE auth_refresh_tokens SET revoked = 1 WHERE family_id = ?",
                    (family_id,),
                )
                await conn.commit()
                raise AuthenticationError("Refresh token reuse detected; token family revoked")

            await conn.execute(
                "UPDATE auth_refresh_tokens SET consumed = 1 WHERE jti = ?",
                (claims.jti,),
            )
            await conn.commit()

        return await self.issue_token_pair(
            subject=claims.sub,
            roles=list(claims.roles),
            permissions=list(claims.permissions),
            idp=claims.idp,
            email=claims.email,
            now=current,
            family_id=family_id,
        )

    async def revoke_jti(
        self,
        jti: str,
        *,
        expires_at: datetime | None = None,
        reason: str = "revoked",
    ) -> None:
        now = datetime.now(UTC)
        async with self._lock:
            conn = await self._db.connect()
            await conn.execute(
                """
                INSERT INTO auth_revoked_jtis (jti, reason, revoked_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(jti) DO UPDATE SET reason = excluded.reason, revoked_at = excluded.revoked_at
                """,
                (jti, reason, _iso(now), _iso(expires_at) if expires_at else None),
            )
            await conn.execute(
                "UPDATE auth_refresh_tokens SET revoked = 1 WHERE jti = ?",
                (jti,),
            )
            await conn.commit()

    async def is_revoked(self, jti: str) -> bool:
        conn = await self._db.connect()
        async with conn.execute("SELECT 1 FROM auth_revoked_jtis WHERE jti = ?", (jti,)) as cursor:
            row = await cursor.fetchone()
        return row is not None

    async def rotate_signing_key(self) -> str:
        new_priv = Ed25519PrivateKey.generate()
        new_kid = f"ww-ed25519-{uuid6.uuid7().hex[-12:]}"
        async with self._lock:
            self._private_keys[new_kid] = new_priv
            self._public_keys[new_kid] = new_priv.public_key()
            self._active_kid = new_kid
        return new_kid

    def get_jwks(self) -> JWKSDocument:
        keys: list[JWKSKey] = []
        for kid, pub in self._public_keys.items():
            raw_pub = pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            keys.append(JWKSKey(kid=kid, x=_b64url_encode(raw_pub)))
        return JWKSDocument(keys=keys)

    def debug_active_kid(self) -> str:
        return self._active_kid

    def parse_unverified_header(self, token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise AuthenticationError("Invalid JWT structure")
        raw = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        return dict(raw) if isinstance(raw, dict) else {}
