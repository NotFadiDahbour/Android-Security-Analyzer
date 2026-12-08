"""Fill :class:`APKInfo` from a scan context."""
from __future__ import annotations

from backend.models.apk_info import APKInfo
from backend.utils.file_utils import safe_display_name


def basic_info(context) -> APKInfo:
    """Facts available even if Androguard cannot parse the file."""
    hashes = context.hashes
    return APKInfo(
        file_name=safe_display_name(context.display_name),
        file_size=context.apk_path.stat().st_size,
        sha256=hashes.sha256, sha1=hashes.sha1, md5=hashes.md5,
        dex_files=list(context.archive.dex_files),
        native_libraries=list(context.archive.native_libraries),
    )


def parse_apk_info(context) -> APKInfo:
    info = basic_info(context)
    apk, manifest = context.apk, context.manifest

    def safe(action, default):
        try:
            return action() or default
        except Exception as exc:
            context.warnings.append(f"Metadata field unavailable: {type(exc).__name__}")
            return default

    info.app_name = safe(apk.get_app_name, "")
    info.package_name = safe(apk.get_package, manifest.package)
    info.version_name = str(safe(apk.get_androidversion_name, ""))
    info.version_code = str(safe(apk.get_androidversion_code, ""))
    info.min_sdk, info.target_sdk = manifest.min_sdk, manifest.target_sdk
    info.main_activity = safe(apk.get_main_activity, "")
    info.permissions = sorted(set(manifest.uses_permissions))
    info.declared_permissions = sorted(manifest.declared_permissions)
    by_kind = {"activity": info.activities, "service": info.services,
               "receiver": info.receivers, "provider": info.providers}
    for component in manifest.components:
        by_kind[component.kind].append(component.name)
    info.signing = context.signing.to_dict()
    return info
