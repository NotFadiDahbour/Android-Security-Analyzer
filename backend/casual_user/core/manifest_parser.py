"""Structured view of AndroidManifest.xml, applying version-dependent defaults."""
from __future__ import annotations

from dataclasses import dataclass, field

NS = "{http://schemas.android.com/apk/res/android}"


@dataclass
class IntentFilter:
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)


@dataclass
class Component:
    kind: str  # activity | service | receiver | provider
    name: str
    exported: bool = False
    permission: str = ""
    enabled: bool = True
    intent_filters: list[IntentFilter] = field(default_factory=list)
    launch_mode: str = ""
    task_affinity: str = ""
    exclude_from_recents: bool = False
    direct_boot_aware: bool = False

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
    cleartext_explicit: bool | None = None
    uses_permissions: list[str] = field(default_factory=list)
    declared_permissions: set[str] = field(default_factory=set)
    components: list[Component] = field(default_factory=list)


def _get(element, name: str) -> str:
    return element.get(NS + name, element.get(name, ""))


def _bool(element, name: str, default: bool | None) -> bool | None:
    value = _get(element, name)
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


def _full_name(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    return name if "." in name else f"{package}.{name}"


def _intent_filter(element) -> IntentFilter:
    return IntentFilter(
        actions=[_get(a, "name") for a in element.findall("action")],
        categories=[_get(c, "name") for c in element.findall("category")],
    )


def _component(element, info: ManifestInfo, app_permission: str) -> Component:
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
    permission = _get(element, "permission") or app_permission
    return Component(
        kind=kind,
        name=_full_name(info.package, _get(element, "name")),
        exported=exported,
        permission=permission,
        enabled=bool(_bool(element, "enabled", True)),
        intent_filters=filters,
        launch_mode=element.get(NS + "launchMode", ""),
        task_affinity=element.get(NS + "taskAffinity", ""),
        exclude_from_recents=element.get(NS + "excludeFromRecents", "").lower() == "true",
        direct_boot_aware=element.get(NS + "directBootAware", "").lower() == "true",
    )


def parse_manifest(root) -> ManifestInfo:
    """Parse an ``Element`` (lxml or ElementTree) for the ``<manifest>`` root."""
    info = ManifestInfo(package=root.get("package", ""))
    sdk = root.find("uses-sdk")
    if sdk is not None:
        info.min_sdk = _int(_get(sdk, "minSdkVersion"), 1)
        info.target_sdk = _int(_get(sdk, "targetSdkVersion"), info.min_sdk)
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for element in root.findall(tag):
            name = _get(element, "name")
            if name:
                info.uses_permissions.append(name)
    for element in root.findall("permission"):
        info.declared_permissions.add(_get(element, "name"))

    app = root.find("application")
    if app is None:
        return info
    info.debuggable = bool(_bool(app, "debuggable", False))
    info.cleartext_explicit = _bool(app, "usesCleartextTraffic", None)
    app_permission = _get(app, "permission")
    for element in app:
        if element.tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            info.components.append(_component(element, info, app_permission))
    return info
