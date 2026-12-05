"""Application configuration, master key encryption box, and first-run bootstrap token."""

from __future__ import annotations

import hmac
import os
import secrets
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Literal

from cryptography.fernet import Fernet
from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
)


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables (prefix ZEROGATE_, fallback AVAHI_UI_)."""

    model_config = SettingsConfigDict(
        env_prefix="ZEROGATE_",
        env_file=None,
        extra="ignore",
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            env_settings,
            EnvSettingsSource(settings_cls, env_prefix="AVAHI_UI_"),
            dotenv_settings,
            file_secret_settings,
        )

    # Default bind inside isolated LXC container; overridable via ZEROGATE_HOST
    host: str = "0.0.0.0"  # nosec B104
    port: int = 8080
    web_interfaces: str = ""
    data_dir: Path = Field(default=Path("/var/lib/zerogate"))
    config_dir: Path = Field(default=Path("/etc/zerogate"))
    avahi_dir: Path = Field(default=Path("/etc/avahi"))
    static_dir: Path | None = None
    db_url: str | None = None

    trust_proxy_headers: bool = False
    cookie_secure: Literal["auto", "true", "false"] = "auto"
    session_ttl_hours: int = 24
    mock_system: bool = False
    enable_reflector_sockets: bool = True
    log_level: str = "INFO"

    # Optional initial OIDC seeding
    oidc_display_name: str | None = None
    oidc_issuer_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None

    @property
    def resolved_db_path(self) -> Path:
        return self.data_dir / "zerogate.db"

    @property
    def resolved_db_url(self) -> str:
        if self.db_url:
            return self.db_url
        return f"sqlite+aiosqlite:///{self.resolved_db_path}"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"

    @property
    def resolved_static_dir(self) -> Path | None:
        if self.static_dir is not None:
            return self.static_dir if self.static_dir.is_dir() else None
        candidates = [
            Path(__file__).resolve().parent / "static",
            Path(__file__).resolve().parents[2] / "frontend" / "dist",
        ]
        for candidate in candidates:
            if candidate.is_dir() and (candidate / "index.html").is_file():
                return candidate
        return None

    def ensure_directories(self) -> None:
        """Create required runtime directories safely."""
        for directory, mode in (
            (self.data_dir, 0o750),
            (self.config_dir, 0o750),
            (self.backup_dir, 0o750),
        ):
            directory.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(directory, mode)
            except OSError:
                pass


def _atomic_write_secret(path: Path, content: bytes) -> None:
    """Write a secret file atomically with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(content)
        os.replace(tmp_name, path)
        os.chmod(path, 0o600)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class SecretBox:
    """Symmetric Fernet encryption backed by {config_dir}/master.key."""

    def __init__(self, key_path: Path) -> None:
        self.key_path = key_path
        self._fernet = Fernet(self._load_or_create_key())

    def _load_or_create_key(self) -> bytes:
        if self.key_path.exists():
            raw = self.key_path.read_bytes().strip()
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass
            return raw

        key = Fernet.generate_key()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(
                str(self.key_path),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            with os.fdopen(fd, "wb") as handle:
                handle.write(key + b"\n")
            return key
        except FileExistsError:
            return self.key_path.read_bytes().strip()

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")


class BootstrapTokenManager:
    """Manages the one-time first-run setup token in {config_dir}/bootstrap.token."""

    def __init__(self, token_path: Path) -> None:
        self.token_path = token_path

    def exists(self) -> bool:
        return self.token_path.is_file()

    def ensure_token(self) -> str:
        if self.token_path.is_file():
            existing = self.token_path.read_text(encoding="utf-8").strip()
            if existing:
                return existing
        token = secrets.token_urlsafe(24)
        _atomic_write_secret(self.token_path, (token + "\n").encode("utf-8"))
        return token

    def verify(self, candidate: str) -> bool:
        if not candidate or not self.token_path.is_file():
            return False
        expected = self.token_path.read_text(encoding="utf-8").strip()
        if not expected:
            return False
        return hmac.compare_digest(expected, candidate.strip())

    def clear(self) -> None:
        if self.token_path.exists():
            self.token_path.unlink()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached process-level settings."""
    return Settings()
