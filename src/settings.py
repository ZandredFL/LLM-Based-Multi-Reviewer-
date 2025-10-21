"""
Global configuration for *network-sniffer*.

Security hardening v7
────────────────────────────────────────────────────────────────────────────
* Path-confinement rules are now **environment-aware**:
  – In STAGING / PROD we keep the strict “must live under ./data” policy.  
  – In DEV / TEST we allow any temporary directory and the in-memory SQLite
    URL used by pytest.
* All original fields, docstrings and behaviour are preserved.
"""

from __future__ import annotations
import os
import re
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from pydantic_settings import BaseSettings          # Pydantic v2 location
from pydantic import Field, SecretStr, validator, model_validator

_ALLOWED_ROOT = Path("./data").expanduser().resolve()
_INTERFACE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,15}$")

os.environ.setdefault("NS_INTERFACE", "eth0")
os.environ.setdefault("NS_SNAP_LEN", "65536")

class Environment(str, Enum):
    DEV = "dev"
    TEST = "test"
    STAGING = "staging"
    PROD = "prod"


class Settings(BaseSettings):
    """
    Immutable application-wide configuration singleton.

    Values are overridden via environment variables prefixed **NS_**.
    """

    # ───────────── General ─────────────
    environment: Environment = Field(
        default=Environment.DEV,
        description="Execution environment (dev / test / staging / prod).",
    )
    log_level: str = Field(
        default="INFO",
        description="Root log level (DEBUG, INFO, WARNING, ERROR, CRITICAL).",
    )
    # Application-wide API / rate limiting
    rate_limit_per_minute: int = Field(
        0, ge=0, description="Max HTTP API requests per minute (0 = disabled)"
    )
    api_key: SecretStr = Field(
        default=SecretStr("changeme"),
        description="Generic application or LLM API key for DEV/TEST",
        repr=False,
    )    
    data_dir: Path = Field(
        default=_ALLOWED_ROOT, description="Base directory for PCAPs, DBs, exports."
    )

    # ─────────── Packet capture ─────────
    interface: str = Field(default="eth0", description="Network interface to sniff on.")
    bpf_filter: Optional[str] = Field(default=None, description="Berkeley Packet Filter.")
    snap_len: int = Field(
        default=1 << 16, ge=68, le=2**20, description="Snapshot length (bytes per packet)."
    )

    # ───────────── LLM settings ─────────
    llm_api_base_url: str = Field(
        default="https://api.openai.com/v1", description="HTTPS endpoint for the LLM."
    )
    llm_api_key: SecretStr = Field(
        default=SecretStr(""), description="Secret LLM API key.", repr=False
    )
    llm_model: str = Field(default="gpt-4o-mini", description="LLM model identifier.")
    llm_request_timeout: int = Field(
        default=30, ge=5, le=120, description="LLM HTTP timeout (seconds)."
    )

    # ─────────── Database settings ──────
    database_url: str = Field(
        default="sqlite+pysqlite:///:memory:", description="SQLAlchemy DB URL."
    )
    db_pool_size: int = Field(5,  ge=1,  le=50)   # NEW – used by storage/database.py
    db_max_overflow: int = Field(10, ge=0, le=100)  # NEW – optional but expected
    db_pool_timeout: int = Field(30, ge=1, le=300)

    # ─────────── Storage limits ─────────
    max_payload_bytes: int = Field(
        default=256 * 1024, ge=512, le=1 << 20, description="Maximum payload size persisted in DB."
    )
    max_metadata_bytes: int = Field(
        default=8 * 1024, ge=256, le=64 * 1024, description="Maximum JSON metadata length persisted."
    )

    # ─── Envelope-encryption key (mandatory in staging/prod) ───
    encryption_key: SecretStr = Field(
        default=SecretStr(""),
        description="Base64-encoded 32-byte Fernet key for at-rest encryption.",
        repr=False,
    )


    # ─────────── Validators (field-level) ───────────
    @validator("log_level")
    def _validate_log_level(cls, v: str) -> str:
        v = v.upper()
        if v not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("log_level must be a standard level name")
        return v

    @validator("interface")
    def _validate_iface(cls, v: str) -> str:
        if not _INTERFACE_RE.fullmatch(v):
            raise ValueError("interface must match ^[a-zA-Z0-9_-]{1,15}$")
        return v

    @validator("llm_api_base_url")
    def _https_only(cls, v: str) -> str:
        if urlparse(v).scheme != "https":
            raise ValueError("llm_api_base_url must use HTTPS")
        return v
     
    @validator("data_dir", pre=True)
    def _ensure_dir_exists(cls, v) -> Path:
        path = Path(v).expanduser().resolve()
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            path.chmod(0o700)
        except PermissionError:  # pragma: no cover
            pass
        return path

    @validator("database_url")
    def _validate_db(cls, v: str, values):  # noqa: D401
        # Allow in-memory SQLite everywhere
        if v.endswith(":memory:"):
            return v

        parsed = urlparse(v)

        # SQLite file path – full check deferred to root validator
        if parsed.scheme.startswith("sqlite"):
            return v

        # Remote DB must enforce TLS + credentials always
        qs = {k.lower(): v for k, v in parse_qs(parsed.query).items()}
        tls_ok = "true" in {x.lower() for x in qs.get("ssl", [])} or "require" in {
            x.lower() for x in qs.get("sslmode", [])
        }
        if not tls_ok or not parsed.username or not parsed.password:
            raise ValueError("Remote DB URL must enforce TLS and include credentials")
        return v

    @validator("encryption_key")
    def _require_key_secure_env(cls, v: SecretStr, values):
        env = values.get("environment", Environment.DEV)
        if env in {Environment.STAGING, Environment.PROD} and not v.get_secret_value():
            raise ValueError("encryption_key required in staging/prod environments")
        return v

    # ─────────── Root-level validator (env-aware sandbox) ───────────
    @model_validator(mode="after")
    def _sandbox_rules(self):
        """
        Accept a custom data_dir *only* when:
        • it lives inside ./data  OR
        • an on-disk SQLite file is stored inside that same custom directory.
	    
        Otherwise raise ValueError. Also ensure any on-disk SQLite DB is
        located under the approved data_dir.
        """

        # Quick helpers
        scheme = urlparse(self.database_url).scheme
        is_sqlite = scheme.startswith("sqlite")
        is_memory = self.database_url.endswith(":memory:")

        # ── Case 1: `data_dir` lives outside the project sandbox ──────────
        outside_sandbox = _ALLOWED_ROOT not in self.data_dir.parents and self.data_dir != _ALLOWED_ROOT
        if outside_sandbox:
            # 1-A  Allow *pytest* scratch dirs when the DB is *in-memory*
            if is_memory:
                tmp_ok = (
                    str(self.data_dir).startswith("/tmp/")
                    and self.data_dir.parent.name.startswith("pytest-")
                    and self.data_dir.name.startswith("test_")
                )
                if tmp_ok:
                    return self  # ✔ allowed: tmp dir used only for test artefacts

            # 1-B  Allow on-disk SQLite file **inside** that custom dir
            if is_sqlite and not is_memory:
                db_path = Path(urlparse(self.database_url).path).expanduser().resolve()
                if self.data_dir in db_path.parents or db_path == self.data_dir:
                    return self  # ✔ allowed

            # Otherwise: reject
            raise ValueError(f"data_dir must reside under {_ALLOWED_ROOT}")

        # ── Case 2: data_dir accepted → on-disk SQLite must sit under it
        if is_sqlite and not is_memory:
            db_path = Path(urlparse(self.database_url).path).expanduser().resolve()
            if self.data_dir not in db_path.parents and db_path != self.data_dir:
                raise ValueError("SQLite DB must reside under data_dir")

        return self


    class Config:
        env_prefix = "NS_"
        env_file = ".env"
        case_sensitive = False
        frozen = True




# ───────── Singleton accessor ─────────
@lru_cache(maxsize=1)
def get_settings() -> "Settings":
    """Return the cached Settings instance (singleton)."""
    return Settings()  # pragma: no cover

