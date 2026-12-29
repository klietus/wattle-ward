"""End-to-end tests for OAuth2/OIDC -> EdDSA System JWT exchange, RBAC AuthZ, and AuthN-gated rollback."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from wattle_ward_core.domain.auth import (
    OAuthTokenExchangeRequest,
    Permission,
    Role,
    permissions_for_roles,
)
from wattle_ward_core.domain.enums import (
    EnforcementState,
    VulnerabilitySourceType,
)
from wattle_ward_core.domain.errors import AuthenticationError
from wattle_ward_core.domain.nodes.control import ControlNode
from wattle_ward_core.domain.verification import ShadowTelemetryDigest
from wattle_ward_local.ed25519_keys import generate_ed25519_keypair
from wattle_ward_local.oauth_provider import HTTPOAuthTokenVerifier, OAuthVerifierConfig
from wattle_ward_runtime.api.app import create_app
from wattle_ward_runtime.api.auth import resolve_route_policy
from wattle_ward_runtime.config import WattleWardSettings
from wattle_ward_runtime.container import WattleWardContainer


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_to_b64url(num: int) -> str:
    length = (num.bit_length() + 7) // 8
    return _b64url(num.to_bytes(length, byteorder="big"))


def _make_rsa_idp() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = priv.public_key().public_numbers()
    jwk = {
        "kid": "idp-rsa-2026-01",
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "n": _int_to_b64url(pub_nums.n),
        "e": _int_to_b64url(pub_nums.e),
    }
    return priv, jwk


def _sign_rs256_jwt(
    priv: rsa.RSAPrivateKey, claims: dict[str, Any], kid: str = "idp-rsa-2026-01"
) -> str:
    hdr = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    body = _b64url(json.dumps(claims).encode("utf-8"))
    sig = priv.sign(f"{hdr}.{body}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{hdr}.{body}.{_b64url(sig)}"


async def test_oauth_oidc_token_exchange_rbac_and_authenticated_rollback(tmp_path: Path) -> None:
    """Trade external RS256 OIDC JWTs for short-lived EdDSA System JWTs, enforce RBAC AuthZ across
    roles, require AuthN on emergency rollbacks (blocking anonymous 401), and verify rotation/revocation."""
    idp_priv, idp_jwk = _make_rsa_idp()
    now_ts = int(datetime.now(UTC).timestamp())

    def _idp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [idp_jwk]})
        if req.url.path == "/oauth/token":
            body_text = req.content.decode("utf-8")
            if "code=valid-auth-code" in body_text:
                id_tok = _sign_rs256_jwt(
                    idp_priv,
                    {
                        "iss": "https://idp.corp.internal",
                        "aud": "wattle-ward-client",
                        "sub": "carol@corp.internal",
                        "email": "carol@corp.internal",
                        "groups": ["wattle-admin"],
                        "exp": now_ts + 600,
                        "iat": now_ts,
                    },
                )
                return httpx.Response(200, json={"id_token": id_tok, "token_type": "Bearer"})
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(404)

    oauth_verifier = HTTPOAuthTokenVerifier(
        OAuthVerifierConfig(
            provider_name="okta",
            issuer="https://idp.corp.internal",
            audience="wattle-ward-client",
            client_id="wattle-ward-client",
            client_secret="idp-client-secret",
            authorize_url="https://idp.corp.internal/oauth/authorize",
            token_url="https://idp.corp.internal/oauth/token",
            jwks_url="https://idp.corp.internal/.well-known/jwks.json",
        ),
        transport=httpx.MockTransport(_idp_handler),
    )

    settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path),
        webhook_secret="prod-webhook-secret",
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings, oauth_verifier_override=oauth_verifier) as c:
        # Seed a verified & enforced control so we can test AuthN-gated emergency rollback
        intake = await c.intake_service.ingest_finding(
            {
                "node_id": "vuln:auth-rb-1",
                "source_type": VulnerabilitySourceType.CVE.value,
                "cve_id": "CVE-2026-0812",
                "affected_service": "svc:checkout",
            }
        )
        await c.verification_workflow.execute(intake.vulnerability.node_id)
        mit = await c.mitigation_workflow.synthesize_and_shadow(
            intake.vulnerability.node_id,
            shadow_telemetry=ShadowTelemetryDigest(
                observation_window_hours=24,
                evaluated_requests=10_000_000,
                simulated_drops=0,
                false_positive_probability=0.0,
                p99_latency_delta_ms=0.04,
            ),
        )
        assert mit.evidence_bundle is not None
        kp = generate_ed25519_keypair("sec-lead@corp.internal")
        c.key_verifier.register_key(kp.authorized_key)
        chal = await c.attestation_gate.request_enforcement_token(mit.evidence_bundle.bundle_id)
        await c.attestation_gate.submit_attestation(kp.sign_challenge(chal))

        app = create_app(container=c)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # 1. Public health, JWKS & OAuth authorize URL work without Bearer token
            assert (await client.get("/healthz")).status_code == 200
            jwks_resp = await client.get("/.well-known/jwks.json")
            assert jwks_resp.status_code == 200
            assert jwks_resp.json()["keys"][0]["alg"] == "EdDSA"
            assert jwks_resp.headers["X-Content-Type-Options"] == "nosniff"
            assert jwks_resp.headers["X-Frame-Options"] == "DENY"

            auth_url_resp = await client.get(
                "/auth/oauth/authorize-url",
                params={
                    "redirect_uri": "https://wattle.corp.internal/callback",
                    "code_challenge": "pkce-challenge-123",
                },
            )
            assert auth_url_resp.status_code == 200
            assert "code_challenge=pkce-challenge-123" in auth_url_resp.json()["authorize_url"]

            # 2. Unauthenticated rollback MUST be rejected with 401!
            unauth_rb = await client.post(
                f"/emergency/rollback/{intake.vulnerability.node_id}",
                json={"reason": "attacker_trying_to_strip_waf"},
            )
            assert unauth_rb.status_code == 401
            assert "Bearer" in unauth_rb.headers["WWW-Authenticate"]

            unauth_rule_rb = await client.post(
                "/emergency/rules/rollback/core-lifecycle-rules",
                json={"reason": "attacker_rule_strip"},
            )
            assert unauth_rule_rb.status_code == 401

            # 3. Trade external OIDC RS256 token (responder/viewer) -> System EdDSA JWT
            viewer_oidc = _sign_rs256_jwt(
                idp_priv,
                {
                    "iss": "https://idp.corp.internal",
                    "aud": "wattle-ward-client",
                    "sub": "oncall-bob@corp.internal",
                    "email": "oncall-bob@corp.internal",
                    "groups": ["soc"],
                    "exp": now_ts + 600,
                    "iat": now_ts,
                },
            )
            exch_viewer = await client.post(
                "/auth/token/exchange",
                json={
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token": viewer_oidc,
                    "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
                },
            )
            assert exch_viewer.status_code == 200
            assert exch_viewer.headers["Cache-Control"] == "no-store"
            viewer_jwt = exch_viewer.json()["access_token"]
            viewer_refresh = exch_viewer.json()["refresh_token"]
            assert exch_viewer.json()["roles"] == [Role.RESPONDER.value]

            # Verify /auth/me returns authenticated principal
            me_resp = await client.get(
                "/auth/me", headers={"Authorization": f"Bearer {viewer_jwt}"}
            )
            assert me_resp.status_code == 200
            assert me_resp.json()["sub"] == "oncall-bob@corp.internal"

            # 4. RBAC AuthZ: responder can read telemetry/graph, CANNOT run CI gate or rotate keys
            assert (
                await client.get(
                    "/telemetry/snapshot", headers={"Authorization": f"Bearer {viewer_jwt}"}
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/ci/regression-gate",
                    headers={"Authorization": f"Bearer {viewer_jwt}"},
                    json={"service_id": "svc:checkout", "candidate_image_digest": "img:v2"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/auth/keys/rotate", headers={"Authorization": f"Bearer {viewer_jwt}"}
                )
            ).status_code == 403

            # 5. Authenticated responder CAN trigger emergency rollback (<100ms, no HITL needed!)
            rb_resp = await client.post(
                f"/emergency/rollback/{intake.vulnerability.node_id}",
                headers={"Authorization": f"Bearer {viewer_jwt}"},
                json={"reason": "5xx_spike_oncall"},
            )
            assert rb_resp.status_code == 200
            assert rb_resp.json()["within_slo"] is True
            assert rb_resp.json()["trigger_source"] == "auth_http:oncall-bob@corp.internal"

            ctrl_now = await c.graph_service.get_node(mit.control.node_id)
            assert isinstance(ctrl_now, ControlNode)
            assert ctrl_now.enforcement_state == EnforcementState.ROLLED_BACK

            # 6. OAuth2 Authorization Code + PKCE exchange -> Admin System JWT
            exch_admin = await client.post(
                "/auth/token/exchange",
                json={
                    "grant_type": "authorization_code",
                    "code": "valid-auth-code",
                    "redirect_uri": "https://wattle.corp.internal/callback",
                    "code_verifier": "pkce-verifier-123",
                },
            )
            assert exch_admin.status_code == 200
            admin_jwt = exch_admin.json()["access_token"]
            assert Role.ADMIN.value in exch_admin.json()["roles"]

            # Admin can rotate Ed25519 JWT signing keys and run CI gate
            rot_resp = await client.post(
                "/auth/keys/rotate", headers={"Authorization": f"Bearer {admin_jwt}"}
            )
            assert rot_resp.status_code == 200
            assert len(rot_resp.json()["jwks"]["keys"]) == 2
            assert (
                await client.post(
                    "/ci/regression-gate",
                    headers={"Authorization": f"Bearer {admin_jwt}"},
                    json={"service_id": "svc:checkout", "candidate_image_digest": "img:v2"},
                )
            ).status_code == 200

            # 7. Refresh token rotation & replay detection via HTTP
            ref_resp = await client.post(
                "/auth/token/refresh", json={"refresh_token": viewer_refresh}
            )
            assert ref_resp.status_code == 200
            rotated_refresh = ref_resp.json()["refresh_token"]
            # Replaying old refresh token fails (401) and revokes family!
            assert (
                await client.post("/auth/token/refresh", json={"refresh_token": viewer_refresh})
            ).status_code == 401
            assert (
                await client.post("/auth/token/refresh", json={"refresh_token": rotated_refresh})
            ).status_code == 401

            # 8. Revoking caller's System JWT immediately blocks subsequent requests!
            rev_resp = await client.post(
                "/auth/token/revoke",
                headers={"Authorization": f"Bearer {viewer_jwt}"},
                json={"reason": "shift_ended"},
            )
            assert rev_resp.status_code == 200
            assert (
                await client.get("/auth/me", headers={"Authorization": f"Bearer {viewer_jwt}"})
            ).status_code == 401


async def test_oauth_userinfo_introspection_and_security_hardening(tmp_path: Path) -> None:
    """Verify UserInfo, RFC 7662 Introspection, OIDC attack rejections, dev-token prod block,
    and fail-closed default route policy."""

    def _oauth_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/userinfo":
            if req.headers.get("Authorization") == "Bearer opaque-gh-token":
                return httpx.Response(
                    200,
                    json={
                        "sub": "gh-user-42",
                        "email": "dev@corp.internal",
                        "groups": ["appsec"],
                    },
                )
            return httpx.Response(401)
        if req.url.path == "/introspect":
            body = req.content.decode("utf-8")
            if "token=active-opaque-tok" in body:
                return httpx.Response(
                    200,
                    json={"active": True, "sub": "svc-agent-1", "scope": "wattle:agent"},
                )
            return httpx.Response(200, json={"active": False})
        return httpx.Response(404)

    # 1. UserInfo verification
    ui_verifier = HTTPOAuthTokenVerifier(
        OAuthVerifierConfig(
            provider_name="github",
            userinfo_url="https://oauth.corp.internal/userinfo",
        ),
        transport=httpx.MockTransport(_oauth_handler),
    )
    ident = await ui_verifier.verify_oauth_token("opaque-gh-token")
    assert ident.subject == "gh-user-42"
    assert ident.groups == ["appsec"]
    with pytest.raises(AuthenticationError):
        await ui_verifier.verify_oauth_token("bad-token")

    # 2. RFC 7662 Introspection
    intro_verifier = HTTPOAuthTokenVerifier(
        OAuthVerifierConfig(
            provider_name="keycloak",
            introspection_url="https://oauth.corp.internal/introspect",
            client_id="wattle",
            client_secret="secret",
        ),
        transport=httpx.MockTransport(_oauth_handler),
    )
    ident2 = await intro_verifier.verify_oauth_token("active-opaque-tok")
    assert ident2.subject == "svc-agent-1"
    assert "wattle:agent" in ident2.scopes
    with pytest.raises(AuthenticationError):
        await intro_verifier.verify_oauth_token("inactive-tok")

    # 3. External OIDC `alg: none` and `HS256` key-confusion rejected
    _, idp_jwk = _make_rsa_idp()
    jwks_verifier = HTTPOAuthTokenVerifier(
        OAuthVerifierConfig(
            provider_name="oidc",
            issuer="https://idp.corp.internal",
            static_jwks=[idp_jwk],
        )
    )
    future = int((datetime.now(UTC) + timedelta(minutes=10)).timestamp())
    for bad_alg in ("none", "HS256"):
        hdr = _b64url(json.dumps({"alg": bad_alg, "kid": "idp-rsa-2026-01"}).encode("utf-8"))
        body = _b64url(json.dumps({"sub": "evil", "exp": future}).encode("utf-8"))
        with pytest.raises(AuthenticationError):
            await jwks_verifier.verify_oauth_token(f"{hdr}.{body}.sig")

    # 4. Dev tokens NEVER enabled in prod even if `oauth_allow_dev_tokens=True`
    prod_cfg = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path / "prod_devtok"),
        oauth_allow_dev_tokens=True,
    )
    assert prod_cfg.to_adapter_config()["oauth_allow_dev_tokens"] is False

    # Dev tokens work ONLY in explicit env="dev" + oauth_allow_dev_tokens=True
    dev_settings = WattleWardSettings(
        env="dev",
        auth_enabled=True,
        data_dir=str(tmp_path / "dev_tok"),
        oauth_allow_dev_tokens=True,
    )
    async with WattleWardContainer(dev_settings) as c_dev:
        pair_dev, ident_dev = await c_dev.auth_service.exchange_oauth_token(
            OAuthTokenExchangeRequest(subject_token="dev-oauth:alice@dev.local:appsec")
        )
        assert ident_dev.subject == "alice@dev.local"
        assert Role.APPSEC in pair_dev.roles

    # 5. Fail-closed unknown route policy defaults to AUTH_ADMIN
    unknown_policy = resolve_route_policy("DELETE", "/internal/unknown/path")
    assert unknown_policy.mode == "permission"
    assert unknown_policy.permission == Permission.AUTH_ADMIN
    assert Permission.ROLLBACK_EXECUTE in permissions_for_roles([Role.VIEWER])


async def test_oauth_es256_eddsa_jwks_key_reload_and_error_branches(tmp_path: Path) -> None:
    """Verify ES256 & EdDSA external OIDC JWKS verification, claim checks, and JWT persistence."""
    now_ts = int(datetime.now(UTC).timestamp())

    # 1. ES256 (P-256) external OIDC token verification
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_nums = ec_priv.public_key().public_numbers()
    ec_jwk = {
        "kid": "idp-ec-1",
        "kty": "EC",
        "crv": "P-256",
        "use": "sig",
        "alg": "ES256",
        "x": _b64url(ec_nums.x.to_bytes(32, "big")),
        "y": _b64url(ec_nums.y.to_bytes(32, "big")),
    }
    ec_hdr = _b64url(json.dumps({"alg": "ES256", "typ": "JWT", "kid": "idp-ec-1"}).encode("utf-8"))
    ec_body = _b64url(
        json.dumps(
            {
                "iss": "https://ec.idp.local",
                "aud": "wattle-ec",
                "sub": "ec-user@corp.internal",
                "groups": ["wattle-operator"],
                "exp": now_ts + 300,
                "nbf": now_ts - 5,
            }
        ).encode("utf-8")
    )
    dss_sig = ec_priv.sign(f"{ec_hdr}.{ec_body}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r_int, s_int = decode_dss_signature(dss_sig)
    raw_ec_sig = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
    ec_jwt = f"{ec_hdr}.{ec_body}.{_b64url(raw_ec_sig)}"

    # 2. EdDSA (Ed25519) external OIDC token verification
    ed_priv = Ed25519PrivateKey.generate()
    ed_pub_raw = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    ed_jwk = {
        "kid": "idp-ed-1",
        "kty": "OKP",
        "crv": "Ed25519",
        "use": "sig",
        "alg": "EdDSA",
        "x": _b64url(ed_pub_raw),
    }
    ed_hdr = _b64url(json.dumps({"alg": "EdDSA", "typ": "JWT", "kid": "idp-ed-1"}).encode("utf-8"))
    ed_body = _b64url(
        json.dumps(
            {
                "iss": "https://ec.idp.local",
                "aud": ["wattle-ec", "other"],
                "sub": "ed-user@corp.internal",
                "roles": "wattle-appsec",
                "exp": now_ts + 300,
            }
        ).encode("utf-8")
    )
    ed_sig = ed_priv.sign(f"{ed_hdr}.{ed_body}".encode("ascii"))
    ed_jwt = f"{ed_hdr}.{ed_body}.{_b64url(ed_sig)}"

    verifier = HTTPOAuthTokenVerifier(
        OAuthVerifierConfig(
            provider_name="multi-alg-oidc",
            issuer="https://ec.idp.local",
            audience="wattle-ec",
            static_jwks=[ec_jwk, ed_jwk],
        )
    )
    ec_ident = await verifier.verify_oauth_token(ec_jwt)
    assert ec_ident.subject == "ec-user@corp.internal"
    assert ec_ident.groups == ["wattle-operator"]

    ed_ident = await verifier.verify_oauth_token(ed_jwt)
    assert ed_ident.subject == "ed-user@corp.internal"
    assert ed_ident.groups == ["wattle-appsec"]

    # 3. Negative OIDC checks: wrong issuer, wrong audience, expired, nbf future, unknown kid, unconfigured
    bad_iss_body = _b64url(
        json.dumps(
            {"iss": "https://evil", "aud": "wattle-ec", "sub": "x", "exp": now_ts + 300}
        ).encode()
    )
    bad_iss_jwt = f"{ed_hdr}.{bad_iss_body}.{_b64url(ed_priv.sign(f'{ed_hdr}.{bad_iss_body}'.encode('ascii')))}"
    with pytest.raises(AuthenticationError):
        await verifier.verify_oauth_token(bad_iss_jwt)

    bad_aud_body = _b64url(
        json.dumps(
            {"iss": "https://ec.idp.local", "aud": "wrong", "sub": "x", "exp": now_ts + 300}
        ).encode()
    )
    bad_aud_jwt = f"{ed_hdr}.{bad_aud_body}.{_b64url(ed_priv.sign(f'{ed_hdr}.{bad_aud_body}'.encode('ascii')))}"
    with pytest.raises(AuthenticationError):
        await verifier.verify_oauth_token(bad_aud_jwt)

    exp_body = _b64url(
        json.dumps(
            {"iss": "https://ec.idp.local", "aud": "wattle-ec", "sub": "x", "exp": now_ts - 600}
        ).encode()
    )
    exp_jwt = f"{ed_hdr}.{exp_body}.{_b64url(ed_priv.sign(f'{ed_hdr}.{exp_body}'.encode('ascii')))}"
    with pytest.raises(AuthenticationError):
        await verifier.verify_oauth_token(exp_jwt)

    nbf_body = _b64url(
        json.dumps(
            {
                "iss": "https://ec.idp.local",
                "aud": "wattle-ec",
                "sub": "x",
                "exp": now_ts + 900,
                "nbf": now_ts + 600,
            }
        ).encode()
    )
    nbf_jwt = f"{ed_hdr}.{nbf_body}.{_b64url(ed_priv.sign(f'{ed_hdr}.{nbf_body}'.encode('ascii')))}"
    with pytest.raises(AuthenticationError):
        await verifier.verify_oauth_token(nbf_jwt)

    unconfigured = HTTPOAuthTokenVerifier(OAuthVerifierConfig(provider_name="empty"))
    with pytest.raises(AuthenticationError):
        await unconfigured.verify_oauth_token("opaque-token")
    with pytest.raises(AuthenticationError):
        unconfigured.build_authorize_url(redirect_uri="https://a", state="s")
    with pytest.raises(AuthenticationError):
        await unconfigured.exchange_authorization_code(code="c", redirect_uri="https://a")

    # 4. System JWT signing key persistence across restart + negative HTTP auth error paths
    key_file = tmp_path / "keys" / "jwt.pem"
    settings = WattleWardSettings(
        env="prod",
        data_dir=str(tmp_path / "persist"),
        jwt_key_path=str(key_file),
        enable_reactive_workflows=False,
    )
    async with WattleWardContainer(settings, oauth_verifier_override=verifier) as c1:
        assert key_file.is_file()
        app = create_app(container=c1)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            # Missing subject_token / bad bearer header / unconfigured authorize URL
            assert (
                await client.post("/auth/token/exchange", json={"grant_type": "oauth_access_token"})
            ).status_code == 401
            assert (
                await client.post("/auth/token/exchange", json={"grant_type": "authorization_code"})
            ).status_code == 401
            assert (
                await client.get("/auth/me", headers={"Authorization": "Basic dXNlcjpwYXNz"})
            ).status_code == 401
            assert (
                await client.get(
                    "/auth/oauth/authorize-url", params={"redirect_uri": "https://a/cb"}
                )
            ).status_code == 422

            # Agent report route rejects invalid Bearer JWT (401) and non-agent role JWT (403)
            viewer_pair = await c1.system_token_service.issue_token_pair(
                subject="v@corp",
                roles=[Role.VIEWER],
                permissions=permissions_for_roles([Role.VIEWER]),
            )
            assert (
                await client.post(
                    "/agent-tasks/task-x/report",
                    headers={"Authorization": "Bearer not-a-jwt"},
                    json={"agent_id": "a"},
                )
            ).status_code == 401
            assert (
                await client.post(
                    "/agent-tasks/task-x/report",
                    headers={"Authorization": f"Bearer {viewer_pair.access_token}"},
                    json={"agent_id": "a"},
                )
            ).status_code == 403

    # Re-opening container loads existing PEM key cleanly without regenerating
    pem_before = key_file.read_bytes()
    async with WattleWardContainer(settings, oauth_verifier_override=verifier) as c2:
        assert key_file.read_bytes() == pem_before
        assert c2.auth_service.oauth_verifier.provider_name == "multi-alg-oidc"
        # Verify Ed25519SystemTokenService rejects malformed JWTs, unknown kid, wrong iss/aud
        for bad_tok in ("only-two.parts", "!!!.!!!.!!!", f"{ed_hdr}.{ed_body}.{_b64url(ed_sig)}"):
            with pytest.raises(AuthenticationError):
                await c2.system_token_service.verify_access_token(bad_tok)

    # Verify remaining RBAC route policy mappings
    assert resolve_route_policy("POST", "/mitigations/c1/evidence-bundle").permission == (
        Permission.MITIGATION_BUNDLE
    )
    assert resolve_route_policy("POST", "/agent-tasks/claim").permission == (
        Permission.AGENT_TASK_CLAIM
    )
    assert resolve_route_policy("POST", "/agent-tasks/reap").permission == (
        Permission.AGENT_TASK_MANAGE
    )
    assert resolve_route_policy("POST", "/agent-tasks/t1/cancel").permission == (
        Permission.AGENT_TASK_MANAGE
    )
    assert resolve_route_policy("POST", "/api/soc/simulate").permission == Permission.SOC_SIMULATE
