"""Cross-platform wrapper (app/portable.py): private files and image paths on Linux and Windows.

Each test runs the branch of the OS it runs on (CI runs both ubuntu-latest and windows-latest);
the SDDL parser is pure and tested everywhere.
"""

import numpy as np
import pytest

from app.portable import (
    IS_WINDOWS,
    InsecureFile,
    check_private_file,
    foreign_sids_in_sddl,
    private_file_problem,
    read_image,
    write_image,
    write_private_file,
)
from evaluation.datasets import index_lfw
from tests.helpers import expose_to_other_users

OWNER = "S-1-5-21-1-2-3-1001"


def test_a_private_file_is_readable_by_its_owner_only(tmp_path):
    path = tmp_path / "nested" / "secret.key"
    write_private_file(path, b"secret")
    assert path.read_bytes() == b"secret"
    assert private_file_problem(path) is None
    check_private_file(path)


def test_a_private_file_is_never_overwritten(tmp_path):
    path = tmp_path / "secret.key"
    write_private_file(path, b"first")
    with pytest.raises(FileExistsError):
        write_private_file(path, b"second")
    assert path.read_bytes() == b"first"


def test_a_file_readable_by_other_users_is_reported(tmp_path):
    path = tmp_path / "secret.key"
    write_private_file(path, b"secret")
    expose_to_other_users(path)
    assert private_file_problem(path)
    with pytest.raises(InsecureFile):
        check_private_file(path)


@pytest.mark.skipif(IS_WINDOWS, reason="POSIX branch")
def test_posix_branch_uses_mode_0600(tmp_path):
    path = tmp_path / "secret.key"
    write_private_file(path, b"x")
    assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(not IS_WINDOWS, reason="Windows branch")
def test_windows_branch_leaves_a_single_owner_entry_in_the_acl(tmp_path):
    from app.portable import _windows_sddl, current_user_sid

    path = tmp_path / "secret.key"
    write_private_file(path, b"x")
    sddl = _windows_sddl(path)
    owner_sid = current_user_sid()
    assert "D:P" in sddl  # inheritance removed: the folder's ACL no longer applies
    assert owner_sid in sddl or (owner_sid.endswith("-500") and "LA" in sddl)
    assert foreign_sids_in_sddl(sddl, owner_sid) == []


@pytest.mark.parametrize(
    ("sddl", "foreign"),
    [
        (f"D:PAI(A;;FA;;;{OWNER})", []),
        (f"D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;{OWNER})S:AI", []),
        (f"D:AI(A;ID;0x1200a9;;;BU)(A;ID;FA;;;{OWNER})", ["S-1-5-32-545"]),
        (f"D:(A;;FR;;;WD)(A;;FA;;;{OWNER})", ["S-1-1-0"]),
        (f"D:(A;;FR;;;S-1-5-21-1-2-3-1004)(A;;FA;;;{OWNER})", ["S-1-5-21-1-2-3-1004"]),
        (f"D:(D;;FA;;;WD)(A;;FA;;;{OWNER})", []),  # a deny entry grants nothing
        ("D:NO_ACCESS_CONTROL", ["S-1-1-0"]),  # null DACL: everyone
        ("O:BAG:SY", ["S-1-1-0"]),  # no DACL at all: everyone
    ],
)
def test_sddl_parser_finds_every_foreign_trustee(sddl, foreign):
    assert foreign_sids_in_sddl(sddl, OWNER) == foreign


def test_sddl_parser_accepts_the_local_administrator_as_root_equivalent():
    assert foreign_sids_in_sddl("D:PAI(A;;FA;;;LA)", OWNER) == []


def test_images_are_read_and_written_under_non_ascii_paths(tmp_path):
    folder = tmp_path / "Téléchargements données"
    folder.mkdir()
    image = np.arange(64 * 48, dtype=np.uint8).reshape(64, 48)
    write_image(folder / "empreinte.png", image)
    assert np.array_equal(read_image(folder / "empreinte.png", 0), image)
    assert read_image(folder / "missing.png") is None


def test_lfw_index_accepts_upper_case_extensions_on_every_os(tmp_path):
    person = tmp_path / "Jane_Doe"
    person.mkdir()
    for name in ("a.jpg", "b.JPG", "notes.txt"):
        (person / name).write_bytes(b"")
    assert [p.name for p in index_lfw(tmp_path)["Jane_Doe"]] == ["a.jpg", "b.JPG"]


def test_the_dev_launcher_sets_persistent_defaults_and_keeps_explicit_values():
    from scripts.run_dev import dev_environment

    env = dev_environment({"PHARMATRUST_AUDIT_DB_URL": "sqlite:///elsewhere.db"})
    assert env["PHARMATRUST_IDENTITY_DB_URL"] == "sqlite:///data/identity.db"
    assert env["PHARMATRUST_AUDIT_DB_URL"] == "sqlite:///elsewhere.db"
    assert env["PHARMATRUST_VAULT_MASTER_KEY_FILE"] == "secrets/master.key"
    assert "sqlite://" not in env.values()  # never the in-memory default
