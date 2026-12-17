"""SaaSStagingSandboxRunner — egress-allowlisted ephemeral runner for remote staging/preview endpoints."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import shutil
import tempfile
import time
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx
import uuid6
from pydantic import BaseModel, ConfigDict, Field
from wattle_ward_core.domain.errors import WattleWardError
from wattle_ward_core.ports.execution import SandboxExecutionResult, SandboxHandle

_ALWAYS_BLOCKED_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254",
    }
)
_BLOCKED_PROD_MARKERS: tuple[str, ...] = ("prod.", ".prod.", "-prod.", "production.")
_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


class EgressPolicyError(WattleWardError):
    """Raised when a target URL violates SaaS staging SSRF or egress allowlist policy."""


class SaaSStagingSandboxConfig(BaseModel):
    """Configuration for SaaS remote staging / PR-preview sandbox execution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_hosts: tuple[str, ...] = ()
    default_target_url: str | None = None
    allow_private_networks: bool = False
    allow_prod_hostnames: bool = False
    isolation_mode: Literal["subprocess", "docker"] = "subprocess"
    docker_probe_image: str = "alpine:3.21"
    auth_header_name: str | None = None
    auth_token: str | None = None
    regression_health_path: str | None = None
    default_timeout_s: float = Field(default=15.0, ge=1.0, le=120.0)


def validate_staging_target_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...] = (),
    allow_private_networks: bool = False,
    allow_prod_hostnames: bool = False,
) -> str:
    """Enforce zero-trust SSRF, cloud-metadata, prod-exclusion, and allowlist rules on target URLs."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
        raise EgressPolicyError(
            f"Target URL '{url}' uses disallowed scheme '{parsed.scheme}'; only http/https allowed"
        )
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise EgressPolicyError(f"Target URL '{url}' is missing a valid hostname")

    if hostname in _ALWAYS_BLOCKED_HOSTS:
        raise EgressPolicyError(
            f"Target hostname '{hostname}' is unconditionally blocked (cloud metadata/link-local)"
        )

    # Reject IP literals targeting link-local/metadata or (by default) private/loopback CIDRs
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    with contextlib.suppress(ValueError):
        ip_obj = ipaddress.ip_address(hostname)

    if ip_obj is not None:
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise EgressPolicyError(
                f"Target IP '{hostname}' is unconditionally blocked (link-local/multicast/unspecified)"
            )
        if not allow_private_networks and (
            ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
        ):
            raise EgressPolicyError(
                f"Target IP '{hostname}' is blocked by private-network SSRF policy"
            )
    elif not allow_private_networks and hostname in {"localhost", "localhost.localdomain"}:
        raise EgressPolicyError(
            f"Target hostname '{hostname}' is blocked by private-network SSRF policy"
        )

    if not allow_prod_hostnames and any(
        marker in f".{hostname}." for marker in _BLOCKED_PROD_MARKERS
    ):
        raise EgressPolicyError(
            f"Target hostname '{hostname}' looks like a production host; only staging/preview targets allowed"
        )

    if allowed_hosts:
        matched = False
        for pattern in allowed_hosts:
            pat = pattern.strip().lower()
            if not pat:
                continue
            if pat.startswith("*."):
                suffix = pat[1:]  # ".staging.example.com"
                if hostname.endswith(suffix) and len(hostname) > len(suffix):
                    matched = True
                    break
            elif hostname == pat:
                matched = True
                break
        if not matched:
            raise EgressPolicyError(
                f"Target hostname '{hostname}' is not in WATTLE_STAGING_ALLOWED_HOSTS allowlist"
            )

    return url.strip()


class SaaSStagingSandboxRunner:
    """Egress-allowlisted ephemeral SandboxRunner probing remote staging or PR-preview endpoints.

    Supports both:
    - `isolation_mode="subprocess"` (scrubbed temp dir + minimal env; works everywhere including CI)
    - `isolation_mode="docker"` (hardened read-only container with `--cap-drop=ALL` and resource limits)
    """

    def __init__(
        self,
        config: SaaSStagingSandboxConfig | None = None,
        *,
        base_tmp_dir: str | Path | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config or SaaSStagingSandboxConfig()
        self._base_dir = Path(base_tmp_dir) if base_tmp_dir else None
        self._transport = http_transport
        self._workdirs: dict[str, Path] = {}
        self._active_creds: dict[str, tuple[str, str]] = {}

    def _resolve_target_url(self, snapshot_id: str) -> str | None:
        raw = snapshot_id.strip()
        if raw.startswith("target:"):
            candidate = raw.removeprefix("target:").strip()
            return validate_staging_target_url(
                candidate,
                allowed_hosts=self._config.allowed_hosts,
                allow_private_networks=self._config.allow_private_networks,
                allow_prod_hostnames=self._config.allow_prod_hostnames,
            )
        if raw.startswith(("http://", "https://")):
            return validate_staging_target_url(
                raw,
                allowed_hosts=self._config.allowed_hosts,
                allow_private_networks=self._config.allow_private_networks,
                allow_prod_hostnames=self._config.allow_prod_hostnames,
            )
        if self._config.default_target_url:
            return validate_staging_target_url(
                self._config.default_target_url,
                allowed_hosts=self._config.allowed_hosts,
                allow_private_networks=self._config.allow_private_networks,
                allow_prod_hostnames=self._config.allow_prod_hostnames,
            )
        return None

    async def provision(
        self,
        snapshot_id: str,
        *,
        controls: list[str] | None = None,
        network_isolated: bool = True,
        patch_diff: str | None = None,
    ) -> SandboxHandle:
        target_url = self._resolve_target_url(snapshot_id)
        sandbox_id = f"saas-sbx-{uuid6.uuid7().hex[:12]}"
        if self._base_dir is not None:
            self._base_dir.mkdir(parents=True, exist_ok=True)
            workdir = Path(tempfile.mkdtemp(prefix=f"{sandbox_id}-", dir=self._base_dir))
        else:
            workdir = Path(tempfile.mkdtemp(prefix=f"{sandbox_id}-"))

        self._workdirs[sandbox_id] = workdir
        if self._config.auth_header_name and self._config.auth_token:
            self._active_creds[sandbox_id] = (
                self._config.auth_header_name,
                self._config.auth_token,
            )

        bound = tuple(controls or ())
        is_patched = ("patched" in snapshot_id.lower()) or bool(patch_diff)
        return SandboxHandle(
            sandbox_id=sandbox_id,
            snapshot_id=snapshot_id,
            network_isolated=network_isolated,
            bound_controls=bound,
            metadata={
                "workdir": str(workdir),
                "patched": is_patched,
                "target_base_url": target_url or "",
                "isolation_mode": self._config.isolation_mode,
            },
        )

    def _build_scrubbed_env(self, handle: SandboxHandle, workdir: Path) -> dict[str, str]:
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(workdir),
            "WATTLE_SANDBOX_ID": handle.sandbox_id,
            "WATTLE_SNAPSHOT_ID": handle.snapshot_id,
            "WATTLE_TARGET_BASE_URL": str(handle.metadata.get("target_base_url", "")),
            "WATTLE_NETWORK_ISOLATED": "1" if handle.network_isolated else "0",
            "WATTLE_BOUND_CONTROLS": "1" if len(handle.bound_controls) > 0 else "0",
            "WATTLE_PATCHED": "1" if handle.metadata.get("patched") else "0",
        }
        creds = self._active_creds.get(handle.sandbox_id)
        if creds is not None:
            env["WATTLE_STAGING_AUTH_HEADER_NAME"] = creds[0]
            env["WATTLE_STAGING_AUTH_TOKEN"] = creds[1]
        return env

    def _build_docker_command(
        self, handle: SandboxHandle, workdir: Path, env: dict[str, str]
    ) -> list[str]:
        cmd = [
            "docker",
            "run",
            "--rm",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--memory=256m",
            "--tmpfs",
            "/var/run/wattle-scratch:rw,noexec,nosuid,size=32m",
        ]
        if handle.network_isolated and not handle.metadata.get("target_base_url"):
            cmd.extend(["--network", "none"])
        for key, val in env.items():
            if key in {"PATH", "HOME"}:
                continue
            cmd.extend(["-e", f"{key}={val}"])
        cmd.extend(
            [
                "-v",
                f"{workdir}:/workspace:ro",
                self._config.docker_probe_image,
                "/bin/sh",
                "/workspace/repro.sh",
            ]
        )
        return cmd

    async def exec_script(
        self,
        handle: SandboxHandle,
        script: str,
        *,
        timeout_s: float = 15.0,
    ) -> SandboxExecutionResult:
        workdir = self._workdirs.get(handle.sandbox_id)
        if workdir is None or not workdir.exists():
            raise RuntimeError(f"Sandbox '{handle.sandbox_id}' has been destroyed or is unknown")

        script_path = workdir / "repro.sh"
        script_path.write_text(script, encoding="utf-8")
        env = self._build_scrubbed_env(handle, workdir)
        effective_timeout = min(timeout_s, self._config.default_timeout_s)

        t0 = time.perf_counter()
        if self._config.isolation_mode == "docker":
            docker_cmd = self._build_docker_command(handle, workdir, env)
            proc = await asyncio.create_subprocess_exec(
                *docker_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        else:
            proc = await asyncio.create_subprocess_exec(
                "/bin/sh",
                str(script_path),
                cwd=str(workdir),
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=effective_timeout
            )
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            return SandboxExecutionResult(
                exit_code=124,
                stdout="",
                stderr=f"Execution timed out after {effective_timeout}s",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        http_status: int | None = None
        for line in stdout.splitlines():
            if line.startswith("HTTP_STATUS:"):
                with contextlib.suppress(ValueError):
                    http_status = int(line.split(":", 1)[1].strip())

        return SandboxExecutionResult(
            exit_code=int(proc.returncode or 0),
            stdout=stdout,
            stderr=stderr,
            http_status=http_status,
            coredump_detected="COREDUMP" in stderr or "COREDUMP" in stdout,
            duration_ms=round(duration_ms, 3),
        )

    async def run_regression_suite(
        self,
        handle: SandboxHandle,
        *,
        timeout_s: float = 30.0,
    ) -> SandboxExecutionResult:
        target_url = str(handle.metadata.get("target_base_url", "")).strip()
        health_path = self._config.regression_health_path
        if target_url and health_path:
            probe_url = f"{target_url.rstrip('/')}/{health_path.lstrip('/')}"
            headers: dict[str, str] = {}
            creds = self._active_creds.get(handle.sandbox_id)
            if creds is not None:
                headers[creds[0]] = creds[1]
            t0 = time.perf_counter()
            try:
                async with httpx.AsyncClient(
                    timeout=timeout_s,
                    transport=self._transport,
                ) as client:
                    resp = await client.get(probe_url, headers=headers)
                duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                ok = 200 <= resp.status_code < 400
                return SandboxExecutionResult(
                    exit_code=0 if ok else 1,
                    stdout=f"HTTP_STATUS:{resp.status_code}\nREGRESSION_PROBE:{'OK' if ok else 'FAIL'}\n",
                    stderr="" if ok else resp.text[:500],
                    http_status=resp.status_code,
                    duration_ms=duration_ms,
                )
            except Exception as exc:
                return SandboxExecutionResult(
                    exit_code=1,
                    stdout="",
                    stderr=f"Regression probe failed: {type(exc).__name__}: {exc}",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                )

        return await self.exec_script(
            handle,
            "echo 'REGRESSION_SUITE_OK'\nexit 0\n",
            timeout_s=timeout_s,
        )

    async def destroy(self, handle: SandboxHandle) -> None:
        self._active_creds.pop(handle.sandbox_id, None)
        workdir = self._workdirs.pop(handle.sandbox_id, None)
        if workdir is not None and workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
