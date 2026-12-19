"""Operating-system differences, isolated in one place (Linux/macOS and Windows).

Private files (keys, master key)
- POSIX: created with mode 0600 (O_EXCL, no window where the file is readable by others); a file
  with any group/other bit is refused.
- Windows: there are no mode bits (os.chmod only toggles read-only), access is an ACL. The file is
  created empty, its ACL is reset to the current user only (icacls, by SID so it works in every
  Windows language), then the content is written. A file whose ACL lets anyone else than the
  owner, SYSTEM or Administrators in (the root equivalents) is refused, as on POSIX.

Images
- OpenCV cannot open or write a non-ASCII path on Windows (it fails silently). Images are read and
  written through bytes, which works on every OS.
"""

from __future__ import annotations

import os
import re
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path

import cv2
import numpy as np

IS_WINDOWS = sys.platform == "win32"

# SIDs that may read a private file on Windows besides its owner: SYSTEM and Administrators can
# take any file anyway (like root on POSIX).
_ROOT_EQUIVALENT_SIDS = {"S-1-5-18", "S-1-5-32-544"}
_ROOT_EQUIVALENT_SDDL_ALIASES = {"LA"}
_SDDL_ALIASES = {
    "SY": "S-1-5-18",
    "BA": "S-1-5-32-544",
    "WD": "S-1-1-0",
    "BU": "S-1-5-32-545",
    "AU": "S-1-5-11",
    "BG": "S-1-5-32-546",
    "AN": "S-1-5-7",
    "IU": "S-1-5-4",
}
_ACE = re.compile(r"\(([^;()]*);[^;()]*;[^;()]*;[^;()]*;[^;()]*;([^;()]*)[^()]*\)")


class InsecureFile(Exception):
    """A private file (key) is readable by other users."""


def _system32(name: str) -> str:
    """Full path of a Windows system tool (Git Bash and others ship a different `whoami`)."""
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / name)


def _run(args: list[str]) -> str:
    # Fixed system binaries (whoami, icacls) with list arguments, no shell.
    return subprocess.run(  # noqa: S603  # nosec B603
        args, capture_output=True, check=True, timeout=30
    ).stdout.decode("utf-8", "replace")


def current_user_sid() -> str:
    """SID of the user running this process (Windows only)."""
    line = _run([_system32("whoami.exe"), "/user", "/fo", "csv", "/nh"]).strip()
    return line.rsplit(",", 1)[-1].strip().strip('"')


def foreign_sids_in_sddl(sddl: str, owner_sid: str) -> list[str]:
    """SIDs granted access by the DACL of an SDDL string, other than the owner and root equivalents.

    A missing DACL means everyone has access: reported as 'S-1-1-0' (Everyone).
    """
    dacl = sddl.split("D:", 1)[1] if "D:" in sddl else ""
    dacl = dacl.split("S:", 1)[0]
    if not dacl or dacl.startswith("NO_ACCESS_CONTROL"):
        return ["S-1-1-0"]
    foreign = []
    for ace_type, trustee in _ACE.findall(dacl):
        if ace_type not in ("A", "OA"):  # deny and audit entries do not grant anything
            continue
        if trustee in _ROOT_EQUIVALENT_SDDL_ALIASES:
            continue
        sid = _SDDL_ALIASES.get(trustee, trustee)
        if sid != owner_sid and sid not in _ROOT_EQUIVALENT_SIDS:
            foreign.append(sid)
    return foreign


def _windows_sddl(path: Path) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        saved = Path(tmp) / "acl.txt"
        _run([_system32("icacls.exe"), str(path), "/save", str(saved)])
        # icacls /save writes UTF-16: the file name on one line, its SDDL on the next.
        return saved.read_bytes().decode("utf-16").splitlines()[-1]


def restrict_to_owner(path: Path) -> None:
    """Make a file readable by its owner only (mode 0600 / owner-only ACL)."""
    if IS_WINDOWS:
        _run(
            [
                _system32("icacls.exe"),
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"*{current_user_sid()}:F",
            ]
        )
    else:
        os.chmod(path, 0o600)


def private_file_problem(path: Path) -> str | None:
    """None if only the owner (and root equivalents) can read the file, otherwise the reason."""
    if IS_WINDOWS:
        foreign = foreign_sids_in_sddl(_windows_sddl(path), current_user_sid())
        if foreign:
            return f"{path} is readable by other accounts ({', '.join(foreign)})"
        return None
    if os.stat(path).st_mode & 0o077:
        return f"{path} is accessible by other users: chmod 600"
    return None


def check_private_file(path: Path) -> None:
    problem = private_file_problem(path)
    if problem:
        raise InsecureFile(problem)


def write_private_file(path: Path, data: bytes) -> None:
    """Create a NEW file readable by its owner only. Refuses to overwrite an existing file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    if IS_WINDOWS:
        os.close(fd)  # restrict the ACL of the empty file before any secret is written
        restrict_to_owner(path)
        fd = os.open(path, os.O_WRONLY | os.O_BINARY)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def read_image(path: Path, flags: int = cv2.IMREAD_COLOR) -> np.ndarray | None:
    """cv2.imread that also works with non-ASCII paths on Windows. None if unreadable."""
    try:
        raw = np.fromfile(str(path), dtype=np.uint8)
    except OSError:
        return None
    return cv2.imdecode(raw, flags) if raw.size else None


def write_image(path: Path, image: np.ndarray) -> None:
    """cv2.imwrite that also works with non-ASCII paths on Windows; raises on failure."""
    ok, encoded = cv2.imencode(Path(path).suffix or ".png", image)
    if not ok:
        raise ValueError(f"cannot encode an image for {path}")
    Path(path).write_bytes(encoded.tobytes())
