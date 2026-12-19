"""End-to-end check of the Docker deployment (A14), the same script on Linux and Windows.

    python scripts/smoke_compose.py [--keep]

1. Makes THROWAWAY key material (PKI + master key) in a temporary folder: your secrets/ and
   pki/ are never used or touched.
2. docker compose build + up (project "pharmatrust-smoke", HTTPS on port 8443).
3. Checks through Caddy: the UI is served over TLS 1.3, verified against Caddy's own root;
   TLS 1.2 is refused; a bad request gets 422 and no session 401; the app started, so the vault
   accepted the master key copied by the entrypoint (mode 0600 in a tmpfs); and A1: 25 challenge
   requests carrying 25 different forged X-Forwarded-For headers are counted as ONE client
   (429 after the auth limit of 20), because Caddy overwrites the header.
4. docker compose down -v (unless --keep).
Exit code 0 only if every check passed. Needs Docker with Linux containers.
"""

import argparse
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT, PORT, HOST = "pharmatrust-smoke", 8443, "pharmatrust.local"
HTTP_PORT = 18080  # plain HTTP, redirected to HTTPS by the edge
RESULTS: list[tuple[str, bool]] = []


def run(*args, check=True, **kwargs):
    print("$", " ".join(map(str, args)), flush=True)
    return subprocess.run(  # noqa: S603  # nosec B603 - fixed commands
        list(map(str, args)), check=check, text=True, encoding="utf-8", errors="replace", **kwargs
    )


def compose(env, *args, **kwargs):
    return run("docker", "compose", "-p", PROJECT, *args, env=env, cwd=ROOT, **kwargs)


def check(label: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((label, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f"  ({detail})" if detail else ""), flush=True)


def tls_context(root_pem: str | None, version: ssl.TLSVersion) -> ssl.SSLContext:
    context = (
        ssl.create_default_context(cadata=root_pem) if root_pem else ssl.create_default_context()
    )
    if not root_pem:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    return context


def request(context, method, path, body=None, headers=None):
    """Minimal HTTP/1.1 over TLS to 127.0.0.1 with SNI and Host = pharmatrust.local."""
    payload = json.dumps(body).encode() if body is not None else b""
    lines = [f"{method} {path} HTTP/1.1", f"Host: {HOST}", "Connection: close"]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    if body is not None:
        lines += ["Content-Type: application/json", f"Content-Length: {len(payload)}"]
    with socket.create_connection(("127.0.0.1", PORT), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname=HOST) as tls:
            tls.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
            data = b""
            while chunk := tls.recv(65536):
                data += chunk
            version = tls.version()
    status = int(data.split(b" ", 2)[1])
    return status, data.split(b"\r\n\r\n", 1)[-1], version


def response_head(context, path):
    """Status line and headers (lower-cased names) of a GET over TLS."""
    with socket.create_connection(("127.0.0.1", PORT), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname=HOST) as tls:
            tls.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode()
            )
            data = b""
            while chunk := tls.recv(65536):
                data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    return head[0], {k.strip().lower(): v.strip() for k, v in (h.split(":", 1) for h in head[1:])}


def plain_http(path):
    """Status line and Location of a GET in clear text on the HTTP port."""
    with socket.create_connection(("127.0.0.1", HTTP_PORT), timeout=15) as raw:
        raw.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := raw.recv(65536):
            data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    headers = {k.strip().lower(): v.strip() for k, v in (h.split(":", 1) for h in head[1:])}
    return head[0], headers.get("location", "")


def make_keys(folder: Path) -> None:
    run(sys.executable, ROOT / "scripts" / "pki_init.py", "--out", folder / "pki", cwd=folder)
    run(
        sys.executable,
        ROOT / "scripts" / "vault_init.py",
        "--out",
        folder / "secrets" / "master.key",
        cwd=folder,
    )
    (folder / "models").mkdir()


def wait_for_edge(context) -> None:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            if request(context, "GET", "/ui/")[0] == 200:
                return
        except (OSError, ssl.SSLError, IndexError, ValueError):
            pass
        time.sleep(2)
    raise TimeoutError(f"the stack did not answer on https://127.0.0.1:{PORT} within 180 s")


def caddy_root(env) -> str:
    out = compose(
        env,
        "exec",
        "-T",
        "edge",
        "cat",
        "/data/caddy/pki/authorities/local/root.crt",
        capture_output=True,
    )
    return out.stdout


def checks(env) -> None:
    insecure = tls_context(None, ssl.TLSVersion.TLSv1_3)
    wait_for_edge(insecure)
    root = caddy_root(env)
    strict = tls_context(root, ssl.TLSVersion.TLSv1_3)
    status, _, version = request(strict, "GET", "/ui/")
    check(
        "UI served over verified TLS 1.3 through Caddy",
        status == 200 and version == "TLSv1.3",
        f"{status} {version}",
    )
    _, headers = response_head(strict, "/ui/")
    hsts = headers.get("strict-transport-security", "")
    check("HSTS header sent (browsers stay on HTTPS)", "max-age=31536000" in hsts, hsts)
    line, location = plain_http("/ui/")
    check(
        "plain HTTP is redirected to HTTPS",
        line.split(" ")[1] in ("301", "308") and location.startswith("https://"),
        f"{line} -> {location}",
    )
    try:
        request(tls_context(root, ssl.TLSVersion.TLSv1_2), "GET", "/ui/")
        check("TLS 1.2 refused", False, "TLS 1.2 handshake succeeded")
    except (ssl.SSLError, OSError) as exc:
        check("TLS 1.2 refused", True, type(exc).__name__)
    status, body, _ = request(strict, "POST", "/api/v1/auth/challenge", {"purpose": "nonsense"})
    check("bad input is rejected with 422", status == 422, str(status))
    status, _, _ = request(strict, "GET", "/api/v1/me/events")
    check("no session gives 401", status == 401, str(status))
    statuses = [
        request(
            strict,
            "POST",
            "/api/v1/auth/challenge",
            {"purpose": "session"},
            {"X-Forwarded-For": f"203.0.113.{i}"},
        )[0]
        for i in range(25)
    ]
    first_429 = statuses.index(429) + 1 if 429 in statuses else None
    check(
        "A1: forged X-Forwarded-For does not escape the rate limit through the proxy",
        first_429 is not None
        and statuses[: first_429 - 1] == [200] * (first_429 - 1)
        and first_429 <= 21,
        f"first 429 at request {first_429}",
    )
    logs = compose(env, "logs", "app", capture_output=True).stdout
    check(
        "the vault accepted the entrypoint's copy of the master key",
        "Application startup complete" in logs and "VaultError" not in logs,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="leave the stack running")
    args = parser.parse_args()
    if shutil.which("docker") is None:
        raise SystemExit("docker not found: this smoke test needs Docker (Linux containers)")
    folder = Path(tempfile.mkdtemp(prefix="pharmatrust-smoke-"))
    env = {
        **os.environ,
        "PHARMATRUST_HOST_PKI": str(folder / "pki"),
        "PHARMATRUST_HOST_SECRETS": str(folder / "secrets"),
        "PHARMATRUST_HOST_MODELS": str(folder / "models"),
        "PHARMATRUST_HTTPS_PORT": str(PORT),
        "PHARMATRUST_HTTP_PORT": str(HTTP_PORT),
    }
    try:
        make_keys(folder)
        compose(env, "up", "-d", "--build")
        checks(env)
    except Exception as exc:  # noqa: BLE001 - report, then always clean up
        check("stack started and answered", False, repr(exc))
        compose(env, "logs", "--tail", "60", check=False)
    finally:
        if not args.keep:
            compose(env, "down", "-v", check=False)
            shutil.rmtree(folder, ignore_errors=True)
    failed = [label for label, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    raise SystemExit(1 if failed or not RESULTS else 0)


if __name__ == "__main__":
    main()
