"""Structured view of AndroidManifest.xml, applying version-dependent defaults."""
from __future__ import annotations

from dataclasses import dataclass, field

NS = "{http://schemas.android.com/apk/res/android}"
# Android's enum values for protectionLevel as they appear in binary manifests.
PROTECTION_BASE = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}


@dataclass
class IntentFilter:
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    data: list[dict] = field(default_factory=list)
    auto_verify: bool = False


@dataclass
class Component:
    kind: str  # activity | service | receiver | provider
    name: str
    exported: bool = False
    exported_explicit: bool = False
    permission: str = ""
    read_permission: str = ""
    write_permission: str = ""
    enabled: bool = True
    grant_uri_permissions: bool = False
    intent_filters: list[IntentFilter] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)

    @property
    def is_launcher(self) -> bool:
        return any("android.intent.action.MAIN" in f.actions
                   and "android.intent.category.LAUNCHER" in f.categories
                   for f in self.intent_filters)


@dataclass
class ManifestInfo:
    package: str = ""
    min_sdk: int = 1
    target_sdk: int = 1
    debuggable: bool = False
    test_only: bool = False
    allow_backup: bool = True
    backup_rules_declared: bool = False
    cleartext_traffic: bool = True
    cleartext_explicit: bool | None = None
    network_security_config: str = ""
    application_permission: str = ""
    application_attributes: dict = field(default_factory=dict)
    uses_permissions: list[str] = field(default_factory=list)
    declared_permissions: dict[str, str] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)

    def exported_components(self) -> list[Component]:
        return [c for c in self.components if c.exported and c.enabled]


def _attrs(element) -> dict[str, str]:
    return {key.replace(NS, "android:"): value for key, value in element.attrib.items()}


def _get(element, name: str, default: str = "") -> str:
    return element.get(NS + name, element.get(name, default))


def _bool(element, name: str, default: bool | None) -> bool | None:
    value = _get(element, name)
    if value == "":
        return default
    lowered = value.lower()
    if lowered in ("true", "0xffffffff", "-1", "1"):
        return True
    if lowered in ("false", "0x0", "0"):
        return False
    return default  # a resource reference we cannot resolve


def _int(value: str, default: int) -> int:
    try:
        return int(value, 0)
    except (TypeError, ValueError):
        return default


def protection_level(raw: str) -> str:
    """Normalise ``protectionLevel`` to its base level name."""
    if not raw:
        return "normal"
    if raw[0].isdigit():
        return PROTECTION_BASE.get(_int(raw, 0) & 0xF, "normal")
    return raw.split("|")[0]


def _full_name(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def _intent_filter(element) -> IntentFilter:
    return IntentFilter(
        actions=[_get(a, "name") for a in element.findall("action")],
        categories=[_get(c, "name") for c in element.findall("category")],
        data=[{k.removeprefix("android:"): v for k, v in _attrs(d).items()}
              for d in element.findall("data")],
        auto_verify=bool(_bool(element, "autoVerify", False)),
    )


def _component(element, package: str, info: ManifestInfo) -> Component:
    kind = "activity" if element.tag == "activity-alias" else element.tag
    filters = [_intent_filter(f) for f in element.findall("intent-filter")]
    explicit = _bool(element, "exported", None)
    if explicit is not None:
        exported = explicit
    elif kind == "provider":
        # Providers were exported by default only when targeting API 16 or lower.
        exported = info.target_sdk <= 16
    else:
        # Before API 31 an intent filter implied exported=true. From API 31 the
        # attribute is mandatory, so an app omitting it cannot be installed.
        exported = bool(filters)
    permission = _get(element, "permission") or info.application_permission
    return Component(
        kind=kind,
        name=_full_name(package, _get(element, "name")),
        exported=exported,
        exported_explicit=explicit is not None,
        permission=permission,
        read_permission=_get(element, "readPermission") or permission,
        write_permission=_get(element, "writePermission") or permission,
        enabled=bool(_bool(element, "enabled", True)),
        grant_uri_permissions=bool(_bool(element, "grantUriPermissions", False)),
        intent_filters=filters,
        attributes=_attrs(element),
    )


def parse_manifest(root) -> ManifestInfo:
    """Parse an ``Element`` (lxml or ElementTree) for the ``<manifest>`` root."""
    info = ManifestInfo(package=root.get("package", ""))
    sdk = root.find("uses-sdk")
    if sdk is not None:
        info.min_sdk = _int(_get(sdk, "minSdkVersion"), 1)
        info.target_sdk = _int(_get(sdk, "targetSdkVersion"), info.min_sdk)
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        info.uses_permissions += [_get(e, "name") for e in root.findall(tag) if _get(e, "name")]
    for element in root.findall("permission"):
        info.declared_permissions[_get(element, "name")] = protection_level(_get(element, "protectionLevel"))

    app = root.find("application")
    cleartext_default = info.target_sdk <= 27
    info.cleartext_traffic = cleartext_default
    if app is None:
        return info
    info.application_attributes = _attrs(app)
    info.debuggable = bool(_bool(app, "debuggable", False))
    info.test_only = bool(_bool(app, "testOnly", False))
    info.allow_backup = bool(_bool(app, "allowBackup", True))
    info.backup_rules_declared = bool(_get(app, "fullBackupContent") or _get(app, "dataExtractionRules"))
    info.cleartext_explicit = _bool(app, "usesCleartextTraffic", None)
    if info.cleartext_explicit is not None:
        info.cleartext_traffic = info.cleartext_explicit
    info.network_security_config = _get(app, "networkSecurityConfig")
    info.application_permission = _get(app, "permission")
    for element in app:
        if element.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            info.components.append(_component(element, info.package, info))
    return info
