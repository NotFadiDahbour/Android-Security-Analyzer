"""Standardised APK metadata."""
from dataclasses import asdict, dataclass, field


@dataclass
class APKInfo:
    file_name: str = ""
    app_name: str = ""
    package_name: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    file_size: int = 0
    sha256: str = ""
    sha1: str = ""
    md5: str = ""
    permissions: list[str] = field(default_factory=list)
    declared_permissions: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    receivers: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    main_activity: str = ""
    native_libraries: list[str] = field(default_factory=list)
    dex_files: list[str] = field(default_factory=list)
    signing: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)
