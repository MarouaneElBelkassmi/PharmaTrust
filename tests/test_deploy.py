"""A14: the container entrypoint stages host-mounted private keys as 0600 app-owned files.
The full stack (compose, Caddy TLS 1.3, A1 through the proxy) is checked by
scripts/smoke_compose.py."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from app.portable import IS_WINDOWS, private_file_problem

ROOT = Path(__file__).resolve().parent.parent
ENTRYPOINT = ROOT / "deploy" / "entrypoint.sh"
posix_sh = pytest.mark.skipif(
    IS_WINDOWS or shutil.which("sh") is None, reason="needs a POSIX sh and mode bits (Linux)"
)


def _run(tmp_path, with_key=True, with_pki_key=True):
    host, pki, dst, bin_ = (
        tmp_path / "host",
        tmp_path / "pki",
        tmp_path / "dst",
        tmp_path / "bin",
    )
    for folder in (host, pki, dst, bin_):
        folder.mkdir()
    if with_key:
        (host / "master.key").write_text("mk-1:" + "A" * 43 + "=\n", encoding="utf-8")
        os.chmod(host / "master.key", 0o777)  # noqa: S103 - what a Docker Desktop mount shows
    if with_pki_key:
        (pki / "intermediate.key").write_text("test private key\n", encoding="utf-8")
        os.chmod(pki / "intermediate.key", 0o777)  # noqa: S103 - host bind mount permissions
    fake = bin_ / "uvicorn"  # stands in for the server: reports what it was given
    fake.write_text(
        '#!/bin/sh\necho "KEY=$PHARMATRUST_VAULT_MASTER_KEY_FILE '
        'PKI_KEY=$PHARMATRUST_PKI_INTERMEDIATE_KEY_FILE ARGS=$*"\n'
    )
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}",
        "PHARMATRUST_HOST_SECRETS_DIR": str(host),
        "PHARMATRUST_SECRETS_DIR": str(dst),
        "PHARMATRUST_PKI_DIR": str(pki),
        "PHARMATRUST_TRUSTED_PROXIES": "172.28.0.2",
    }
    run = subprocess.run(  # noqa: S603 - fixed command
        [shutil.which("sh"), str(ENTRYPOINT)], capture_output=True, text=True, env=env, timeout=30
    )
    return run, (dst / "master.key", dst / "intermediate.key")


@posix_sh
def test_the_entrypoint_copies_a_world_readable_key_to_an_owner_only_file(tmp_path):
    run, copies = _run(tmp_path)
    assert run.returncode == 0, run.stderr
    assert f"KEY={copies[0]}" in run.stdout and f"PKI_KEY={copies[1]}" in run.stdout
    assert "--forwarded-allow-ips 172.28.0.2" in run.stdout and "--proxy-headers" in run.stdout
    assert all(
        stat.S_IMODE(copy.stat().st_mode) == 0o600 and private_file_problem(copy) is None
        for copy in copies
    )


@posix_sh
def test_the_entrypoint_refuses_to_start_without_a_master_key(tmp_path):
    run, copies = _run(tmp_path, with_key=False)
    assert run.returncode != 0 and "vault_init" in run.stderr
    assert not any(copy.exists() for copy in copies)


@posix_sh
def test_the_entrypoint_refuses_to_start_without_an_intermediate_key(tmp_path):
    run, copies = _run(tmp_path, with_pki_key=False)
    assert run.returncode != 0 and "pki_init" in run.stderr
    assert not any(copy.exists() for copy in copies)


def test_the_image_never_receives_key_material():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").split()
    assert {"secrets", "pki", "shares", "*.key", "*.key.json"} <= set(ignored)


# ---- improvements 4.6: HTTPS is forced in production (camera and keys need a secure context) --


def test_the_edge_tells_browsers_to_use_https_only():
    caddyfile = (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert 'Strict-Transport-Security "max-age=31536000' in caddyfile


def test_plain_http_reaches_the_edge_only_to_be_redirected():
    """Caddy redirects every HTTP request on port 80 to HTTPS (checked live by
    scripts/smoke_compose.py); the application port itself is never published."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"${PHARMATRUST_HTTP_PORT:-80}:80"' in compose
    smoke = (ROOT / "scripts" / "smoke_compose.py").read_text(encoding="utf-8")
    assert "plain HTTP is redirected to HTTPS" in smoke and "HSTS header" in smoke
