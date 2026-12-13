"""Application settings, read from environment variables prefixed PHARMATRUST_.

No secret has a default value here (hard rule 5): secrets come from the environment or from
files generated locally outside the repository.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PHARMATRUST_", env_file=".env", extra="ignore")

    # LAB_MODE mounts the /lab routes (1:N experiment on public data). Off by default
    # (Privacy by Default): production never exposes identification.
    lab_mode: bool = False

    challenge_ttl_seconds: int = 60
    max_biometric_attempts: int = 3
    biometric_lockout_seconds: int = 900
    session_ttl_seconds: int = 900
    api_prefix: str = "/api/v1"

    # Secure by default: without key material on disk the app refuses to start, unless the
    # operator explicitly accepts ephemeral keys (development and tests only).
    allow_ephemeral_keys: bool = False
    pki_dir: str | None = None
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
    lab_results_dir: str = "evaluation/results/lab"

    # Gateway rate limiting (per client and minute).
    enable_rate_limit: bool = True
    rate_limit_per_minute: int = 120
    auth_rate_limit_per_minute: int = 20
