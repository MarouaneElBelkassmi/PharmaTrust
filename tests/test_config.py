"""A2: outside development, every module database must be persistent.

With ephemeral keys refused (production), an in-memory database (the `sqlite://` default) would
silently lose identities, templates and the audit trail at every restart: the app refuses to start.
"""

import pytest

from app.config import Settings, in_memory_database_settings, is_in_memory_url
from app.main import create_app
from app.pki.ca import write_hierarchy
from app.vault.service import generate_master_key_file

MODULES = ("identity", "template", "audit", "mes", "pki", "vault", "state")


def _key_material(tmp_path) -> dict:
    paths = write_hierarchy(tmp_path / "pki")
    generate_master_key_file(tmp_path / "master.key")
    return {
        "allow_ephemeral_keys": False,
        "enable_rate_limit": False,
        "pki_dir": str(paths.online_dir),
        "vault_master_key_file": str(tmp_path / "master.key"),
    }


def _file_databases(tmp_path) -> dict:
    urls = {f"{m}_db_url": f"sqlite:///{(tmp_path / f'{m}.db').as_posix()}" for m in MODULES}
    return {
        **urls,
        "state_db_url": f"sqlite:///{(tmp_path / 'state.db').as_posix()}",  # A3
        "audit_anchor_path": str(tmp_path / "anchor" / "audit.anchor"),  # A7, required
    }


@pytest.mark.parametrize(
    ("url", "memory"),
    [
        ("sqlite://", True),
        ("sqlite:///:memory:", True),
        ("sqlite+pysqlite://", True),
        ("sqlite:///file:shared?mode=memory&cache=shared&uri=true", True),
        ("sqlite:///data/identity.db", False),
        ("sqlite:////srv/pharmatrust/data/audit.db", False),
        ("sqlite:///C:/pharmatrust/data/audit.db", False),
        ("postgresql+psycopg://user:pw@db:5432/identity", False),
    ],
)
def test_in_memory_urls_are_recognised(url, memory):
    assert is_in_memory_url(url) is memory


def test_startup_is_refused_with_the_in_memory_default_outside_development(tmp_path):
    settings = Settings(**_key_material(tmp_path))
    with pytest.raises(RuntimeError, match="in-memory") as refused:
        create_app(settings)
    for module in MODULES:  # the message names every variable to set
        assert f"PHARMATRUST_{module.upper()}_DB_URL" in str(refused.value)


def test_a_single_in_memory_database_is_enough_to_refuse(tmp_path):
    databases = {**_file_databases(tmp_path), "audit_db_url": "sqlite:///:memory:"}
    settings = Settings(**_key_material(tmp_path), **databases)
    assert in_memory_database_settings(settings) == ["PHARMATRUST_AUDIT_DB_URL"]
    with pytest.raises(RuntimeError, match="PHARMATRUST_AUDIT_DB_URL"):
        create_app(settings)


def test_the_lab_database_only_matters_in_lab_mode(tmp_path):
    keys = _key_material(tmp_path)
    settings = Settings(**keys, **_file_databases(tmp_path))
    assert in_memory_database_settings(settings) == []
    lab = Settings(**keys, **_file_databases(tmp_path), lab_mode=True)
    assert in_memory_database_settings(lab) == ["PHARMATRUST_LAB_DB_URL"]


def test_production_settings_with_file_databases_start_and_persist(tmp_path):
    settings = Settings(**_key_material(tmp_path), **_file_databases(tmp_path))
    app = create_app(settings)
    app.state.services.formula.seed_demo()
    restarted = create_app(settings)
    assert restarted.state.services.formula.read("F-001").active_version == 1


def test_development_mode_keeps_the_in_memory_default():
    app = create_app(Settings(allow_ephemeral_keys=True, enable_rate_limit=False))
    assert app.state.services.settings.identity_db_url == "sqlite://"


# ---- the audit anchor is required outside development (limits list S3 P1) -------------------


def test_startup_is_refused_without_an_audit_anchor_outside_development(tmp_path):
    settings = {**_key_material(tmp_path), **_file_databases(tmp_path)}
    settings["audit_anchor_path"] = None
    with pytest.raises(RuntimeError, match="AUDIT_ANCHOR_PATH"):
        create_app(Settings(**settings))


# ---- improvements 3.5: demo accounts never reach a deployment ---------------------------------


def _with_a_demo_account(tmp_path, **extra):
    from datetime import date, timedelta

    from app.contracts.common import Role

    settings = Settings(**_key_material(tmp_path), **_file_databases(tmp_path), **extra)
    app = create_app(settings.model_copy(update={"allow_demo_accounts": True}))
    app.state.services.identity.create_subject(
        employee_number="DEMO-auditor",
        display_name="Demo auditor",
        function="demo account",
        roles=[Role.AUDITOR],
        authorisation_end=date.today() + timedelta(days=30),
        enroller_id=None,
    )
    return settings


def test_startup_is_refused_when_demo_accounts_exist_outside_development(tmp_path):
    settings = _with_a_demo_account(tmp_path)
    with pytest.raises(RuntimeError, match="demo account"):
        create_app(settings)


def test_demo_accounts_are_accepted_when_explicitly_allowed(tmp_path):
    settings = _with_a_demo_account(tmp_path)
    create_app(settings.model_copy(update={"allow_demo_accounts": True}))


def test_the_local_dev_server_allows_its_demo_accounts():
    from scripts.run_dev import dev_environment

    assert dev_environment({})["PHARMATRUST_ALLOW_DEMO_ACCOUNTS"] == "true"


def test_the_local_dev_server_uses_the_downloaded_face_model(tmp_path, monkeypatch):
    import scripts.run_dev as run_dev

    monkeypatch.setattr(run_dev, "ROOT", tmp_path)
    assert "PHARMATRUST_FACE_MODEL_DIR" not in run_dev.dev_environment({})  # not downloaded
    model = tmp_path / run_dev.FACE_MODEL_DIR
    model.mkdir(parents=True)
    (model / "w600k_mbf.onnx").write_bytes(b"")
    env = run_dev.dev_environment({})
    assert env["PHARMATRUST_FACE_MODEL_DIR"] == run_dev.FACE_MODEL_DIR
    # a value set by the user wins
    assert (
        run_dev.dev_environment({"PHARMATRUST_FACE_MODEL_DIR": "x"})["PHARMATRUST_FACE_MODEL_DIR"]
        == "x"
    )


# ---- improvements 2.5: the 1:N lab gallery size has an enforced maximum -----------------------


def test_the_lab_gallery_size_is_capped_by_configuration(tmp_path):
    from fastapi.testclient import TestClient

    from app.contracts.common import Role
    from tests.helpers import API, make_app, user_headers

    app = make_app(
        lab_mode=True,
        lab_db_url=f"sqlite:///{(tmp_path / 'lab.db').as_posix()}",
        lab_results_dir=str(tmp_path / "results"),
        lab_max_gallery_size=50,
    )
    admin, _ = user_headers(app, Role.SEC_ADMIN)
    body = {"modality": "face", "probe_ref": "synthetic:p0001/1", "gallery_size": 51, "top_k": 5}
    response = TestClient(app).post(f"{API}/lab/identify", json=body, headers=admin)
    assert response.status_code == 422


# ---- improvements 7.3: schema changes on an existing deployment (docs/operations/migrations.md)


def test_a_database_from_an_earlier_version_gains_the_new_tables_and_keeps_its_data(tmp_path):
    import sqlite3

    settings = Settings(**_key_material(tmp_path), **_file_databases(tmp_path))
    create_app(settings).state.services.formula.seed_demo()
    for module, table in (("mes", "fallback_requests"), ("vault", "master_key_rotations")):
        with sqlite3.connect(tmp_path / f"{module}.db") as db:  # as before these tables existed
            db.execute(f"DROP TABLE {table}")
    restarted = create_app(settings)
    assert restarted.state.services.formula.read("F-001").active_version == 1
    for module, table in (("mes", "fallback_requests"), ("vault", "master_key_rotations")):
        with sqlite3.connect(tmp_path / f"{module}.db") as db:
            names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert table in names, (module, table)
