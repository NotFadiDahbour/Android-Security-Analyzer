"""Central configuration. Every value can be overridden with an ``APKSCAN_*`` variable."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from pathlib import Path

from backend.core.exceptions import ConfigurationError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = PROJECT_ROOT / "backend" / "rules"


def _int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer, got {raw!r}") from exc
    if value < minimum:
        raise ConfigurationError(f"{name} must be >= {minimum}")
    return value


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _str(name: str, default: str = "") -> str:
    return os.environ.get(name, "") or default


@dataclass(frozen=True)
class Settings:
    """Immutable settings object passed explicitly to the code that needs it."""

    max_apk_size: int = 100 * 1024 * 1024
    max_uncompressed_size: int = 1024 * 1024 * 1024
    max_entry_count: int = 20_000
    max_compression_ratio: int = 200
    max_entry_size: int = 256 * 1024 * 1024
    max_strings: int = 200_000
    max_string_length: int = 4096
    max_asset_size: int = 2 * 1024 * 1024
    analysis_timeout: int = 600
    analysis_memory_mb: int = 4096

    storage_dir: Path = PROJECT_ROOT / "storage"
    rules_dir: Path = RULES_DIR
    log_level: str = "INFO"

    suspicious_threshold: int = 30
    high_risk_threshold: int = 65

    reputation_enabled: bool = False
    virustotal_api_key: str = field(default="", repr=False)
    reputation_timeout: int = 15

    retention_hours: int = 24
    max_concurrent_scans: int = 2
    max_queued_scans: int = 8
    secret_key: str = field(default="", repr=False)

    @property
    def uploads_dir(self) -> Path:
        return self.storage_dir / "uploads"

    @property
    def reports_dir(self) -> Path:
        return self.storage_dir / "reports"

    @property
    def logs_dir(self) -> Path:
        return self.storage_dir / "logs"

    @property
    def temp_dir(self) -> Path:
        return self.storage_dir / "temporary"

    def with_overrides(self, **changes) -> "Settings":
        return replace(self, **changes)

    def ensure_directories(self) -> None:
        for path in (self.uploads_dir, self.reports_dir, self.logs_dir, self.temp_dir):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)


def load_settings() -> Settings:
    """Build settings from the process environment."""
    d = Settings()
    mb = 1024 * 1024
    settings = Settings(
        max_apk_size=_int("APKSCAN_MAX_APK_MB", d.max_apk_size // mb, 1) * mb,
        max_uncompressed_size=_int("APKSCAN_MAX_UNCOMPRESSED_MB", d.max_uncompressed_size // mb, 1) * mb,
        max_entry_count=_int("APKSCAN_MAX_ENTRIES", d.max_entry_count, 1),
        max_compression_ratio=_int("APKSCAN_MAX_RATIO", d.max_compression_ratio, 2),
        analysis_timeout=_int("APKSCAN_ANALYSIS_TIMEOUT", d.analysis_timeout, 1),
        analysis_memory_mb=_int("APKSCAN_ANALYSIS_MEMORY_MB", d.analysis_memory_mb, 0),
        storage_dir=Path(_str("APKSCAN_STORAGE_DIR", str(d.storage_dir))),
        rules_dir=Path(_str("APKSCAN_RULES_DIR", str(d.rules_dir))),
        log_level=_str("APKSCAN_LOG_LEVEL", d.log_level).upper(),
        suspicious_threshold=_int("APKSCAN_SUSPICIOUS_THRESHOLD", d.suspicious_threshold, 1),
        high_risk_threshold=_int("APKSCAN_HIGH_RISK_THRESHOLD", d.high_risk_threshold, 1),
        reputation_enabled=_bool("APKSCAN_REPUTATION_ENABLED"),
        virustotal_api_key=_str("APKSCAN_VIRUSTOTAL_API_KEY"),
        reputation_timeout=_int("APKSCAN_REPUTATION_TIMEOUT", d.reputation_timeout, 1),
        retention_hours=_int("APKSCAN_RETENTION_HOURS", d.retention_hours, 1),
        max_concurrent_scans=_int("APKSCAN_MAX_CONCURRENT", d.max_concurrent_scans, 1),
        max_queued_scans=_int("APKSCAN_MAX_QUEUED", d.max_queued_scans, 1),
        secret_key=_str("APKSCAN_SECRET_KEY"),
    )
    if not 0 < settings.suspicious_threshold < settings.high_risk_threshold <= 100:
        raise ConfigurationError("Thresholds must satisfy 0 < suspicious < high <= 100")
    return settings
