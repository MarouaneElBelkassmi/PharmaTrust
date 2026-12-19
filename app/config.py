"""Application settings, read from environment variables prefixed PHARMATRUST_.

No secret has a default value here (hard rule 5): secrets come from the environment or from
files generated locally outside the repository.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PHARMATRUST_", env_file=".env", extra="ignore")

    # LAB_MODE mounts the /lab routes (1:N experiment on public data). Off by default
    # (Privacy by Default): production never exposes identification.
    lab_mode: bool = False

    challenge_ttl_seconds: int = 60
    # Challenges are issued without authentication: bound the store (HTTP 429 over the caps).
    max_active_challenges: int = 10_000
    max_challenges_per_client: int = 30
    # A19: head turns asked per N3/N4 challenge (1 to 3), each drawn independently.
    liveness_prompts: int = 1
    max_biometric_attempts: int = 3
    biometric_lockout_seconds: int = 900
    # A4: a failed attack check locks biometrics; a second one within this window suspends.
    pad_repeat_window_seconds: int = 86_400
    # A locked approver needs a sec_admin authorisation, valid this long, to use the fallback.
    fallback_authorisation_seconds: int = 1800
    session_ttl_seconds: int = 900
    api_prefix: str = "/api/v1"

    # Secure by default: without key material on disk the app refuses to start, unless the
    # operator explicitly accepts ephemeral keys (development and tests only).
    allow_ephemeral_keys: bool = False
    # improvements 3.5: outside development, refuse to start while DEMO-* accounts exist
    # (scripts/seed_demo.py); scripts/run_dev.py allows them for the local demo.
    allow_demo_accounts: bool = False
    lab_max_gallery_size: int = 1000  # improvements 2.5: largest 1:N gallery in LAB_MODE
    pki_dir: str | None = None
    pki_intermediate_key_file: str | None = None
    vault_master_key_file: str | None = None
    face_model_dir: str | None = None
    calibration_file: str | None = None
    threshold_policy_file: str | None = None

    # One database per module, each reachable with its own credentials in production.
    identity_db_url: str = "sqlite://"
    template_db_url: str = "sqlite://"
    audit_db_url: str = "sqlite://"
    mes_db_url: str = "sqlite://"
    pki_db_url: str = "sqlite://"
    vault_db_url: str = "sqlite://"
    lab_db_url: str = "sqlite://"
    # Shared short-lived state (challenges, sessions, lockouts, rate limits). None: in memory,
    # one process (development). Set it in production: survives restarts, shared by instances.
    state_db_url: str | None = None
    lab_results_dir: str = "evaluation/results/lab"
    # Append-only record of the audit head OUTSIDE the audit DB (detects a deleted tail, A7).
    audit_anchor_path: str | None = None

    # Gateway rate limiting (per client and minute).
    enable_rate_limit: bool = True
    rate_limit_per_minute: int = 120
    auth_rate_limit_per_minute: int = 20
    # Reverse proxies whose X-Forwarded-For is believed (comma-separated IPs or CIDR networks,
    # e.g. the Caddy edge). Empty: forwarded headers are ignored and the socket address is used.
    trusted_proxies: str = ""

    # Operational alerts on ATTACK_ALERT events (always logged; webhook and e-mail optional).
    alert_webhook_url: str | None = None
    alert_smtp_host: str | None = None
    alert_smtp_port: int = 25
    alert_email_from: str | None = None
    alert_email_to: str | None = None


PERSISTENT_MODULES = ("identity", "template", "audit", "mes", "pki", "vault")


def is_in_memory_url(url: str) -> bool:
    """True for an SQLite database that lives in memory and vanishes with the process."""
    parsed = make_url(url)
    if not parsed.drivername.startswith("sqlite"):
        return False
    database = parsed.database or ""
    return database in ("", ":memory:") or parsed.query.get("mode") == "memory"


def in_memory_database_settings(settings: Settings) -> list[str]:
    """Environment variables whose database is in memory (the lab DB counts only in LAB_MODE)."""
    modules = PERSISTENT_MODULES + (("lab",) if settings.lab_mode else ())
    found = [
        f"PHARMATRUST_{module.upper()}_DB_URL"
        for module in modules
        if is_in_memory_url(getattr(settings, f"{module}_db_url"))
    ]
    if settings.state_db_url is None or is_in_memory_url(settings.state_db_url):
        found.append("PHARMATRUST_STATE_DB_URL")
    return found
