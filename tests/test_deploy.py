"""A14: the container entrypoint turns a host-mounted master key (whatever its mode bits, 0777
under Docker Desktop) into a 0600 copy that the vault accepts. The full stack (compose, Caddy
TLS 1.3, A1 through the proxy) is checked by scripts/smoke_compose.py."""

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


def _run(tmp_path, with_key=True):
    host, dst, bin_ = tmp_path / "host", tmp_path / "dst", tmp_path / "bin"
    for folder in (host, dst, bin_):
        folder.mkdir()
    if with_key:
        (host / "master.key").write_text("mk-1:" + "A" * 43 + "=\n", encoding="utf-8")
        os.chmod(host / "master.key", 0o777)  # noqa: S103 - what a Docker Desktop mount shows
    fake = bin_ / "uvicorn"  # stands in for the server: reports what it was given
    fake.write_text('#!/bin/sh\necho "KEY=$PHARMATRUST_VAULT_MASTER_KEY_FILE ARGS=$*"\n')
    fake.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}",
        "PHARMATRUST_HOST_SECRETS_DIR": str(host),
        "PHARMATRUST_SECRETS_DIR": str(dst),
        "PHARMATRUST_TRUSTED_PROXIES": "172.28.0.2",
    }
    run = subprocess.run(  # noqa: S603 - fixed command
        [shutil.which("sh"), str(ENTRYPOINT)], capture_output=True, text=True, env=env, timeout=30
    )
    return run, dst / "master.key"


@posix_sh
def test_the_entrypoint_copies_a_world_readable_key_to_an_owner_only_file(tmp_path):
    run, copy = _run(tmp_path)
    assert run.returncode == 0, run.stderr
    assert f"KEY={copy}" in run.stdout
    assert "--forwarded-allow-ips 172.28.0.2" in run.stdout and "--proxy-headers" in run.stdout
    assert stat.S_IMODE(copy.stat().st_mode) == 0o600 and private_file_problem(copy) is None


@posix_sh
def test_the_entrypoint_refuses_to_start_without_a_master_key(tmp_path):
    run, copy = _run(tmp_path, with_key=False)
    assert run.returncode != 0 and "vault_init" in run.stderr and not copy.exists()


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
