"""Safe communication with Android devices through Android Debug Bridge."""

import re
from pathlib import Path

from backend.core.exceptions import AnalysisError, MissingDependencyError
from backend.dynamic_vuln_scanner.runtime_models import DeviceInfo
from backend.utils.command_runner import CommandResult, find_tool, run_command

# Accepted characters in Android ADB device serials.
_SERIAL_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

# Accepted format for Android application package names.
_PACKAGE_PATTERN = re.compile(
    r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$"
)

# Accepted formats for Android activity class names.
_ACTIVITY_PATTERN = re.compile(
    r"^(?:\.[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)$"
)


class ADBClient:
    """Provides a controlled interface for executing ADB commands."""

    def __init__(
        self,
        adb_path: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.adb_path = adb_path or find_tool("adb")

        if not self.adb_path:
            raise MissingDependencyError(
                "ADB was not found. Install Android Platform Tools and add ADB to PATH."
            )

        if timeout <= 0:
            raise ValueError("ADB timeout must be greater than zero.")

        self.timeout = timeout

    def _run(
        self,
        *args: str,
        serial: str | None = None,
        timeout: float | None = None,
        check: bool = True,
    ) -> CommandResult:
        """Run one ADB command, optionally targeting a specific device."""

        if not args:
            raise ValueError("An ADB command is required.")

        command = [self.adb_path]

        if serial is not None:
            if not _SERIAL_PATTERN.fullmatch(serial):
                raise ValueError("Invalid ADB device serial.")

            command.extend(["-s", serial])

        command.extend(args)

        effective_timeout = self.timeout if timeout is None else timeout

        if effective_timeout <= 0:
            raise ValueError("ADB timeout must be greater than zero.")

        return run_command(
            command,
            timeout=effective_timeout,
            check=check,
        )

    def list_devices(self) -> list[DeviceInfo]:
        """Return Android devices currently detected by ADB."""

        result = self._run("devices", "-l")
        devices = []

        for line in result.stdout.splitlines():
            parts = line.split()

            # Skip the header and any incomplete lines.
            if len(parts) < 2 or parts[0] == "List":
                continue

            serial = parts[0]
            state = parts[1]

            # Extract additional device properties.
            properties = {}

            for item in parts[2:]:
                if ":" not in item:
                    continue

                key, value = item.split(":", 1)
                properties[key] = value

            device = DeviceInfo(
                serial=serial,
                state=state,
                model=properties.get("model", ""),
                is_emulator=serial.startswith("emulator-"),
            )

            devices.append(device)

        return devices

    def get_device_info(self, serial: str) -> DeviceInfo:
        """Retrieve device properties and determine whether it is an emulator."""

        if not _SERIAL_PATTERN.fullmatch(serial):
            raise ValueError("Invalid ADB device serial.")

        connected_devices = self.list_devices()

        device = next(
            (item for item in connected_devices if item.serial == serial),
            None,
        )

        if device is None:
            raise ValueError("The specified device is not connected.")

        if device.state != "device":
            raise ValueError(
                f"The specified device is not ready. Current state: {device.state}"
            )

        result = self._run("shell", "getprop", serial=serial)

        properties = {}

        for line in result.stdout.splitlines():
            if not line.startswith("[") or not line.endswith("]"):
                continue

            if "]: [" not in line:
                continue

            key, value = line[1:-1].split("]: [", 1)
            properties[key] = value

        model = properties.get("ro.product.model", "")
        manufacturer = properties.get("ro.product.manufacturer", "")
        android_version = properties.get("ro.build.version.release", "")

        try:
            sdk_version = int(properties.get("ro.build.version.sdk", ""))
        except ValueError:
            sdk_version = None

        hardware = properties.get("ro.hardware", "").lower()

        is_emulator = (
            serial.startswith("emulator-")
            or properties.get("ro.kernel.qemu") == "1"
            or properties.get("ro.boot.qemu") == "1"
            or hardware in {"goldfish", "ranchu", "cutf_cvm"}
            or manufacturer.lower() in {"genymotion", "genymobile"}
        )

        return DeviceInfo(
            serial=serial,
            state=device.state,
            model=model,
            manufacturer=manufacturer,
            android_version=android_version,
            sdk_version=sdk_version,
            is_emulator=is_emulator,
        )

    def require_emulator(self, serial: str) -> DeviceInfo:
        """Reject devices that are not identified as Android emulators."""

        device = self.get_device_info(serial)

        if not device.is_emulator:
            raise AnalysisError(
                "Dynamic analysis is restricted to Android emulators. "
                f"Refusing to use device '{serial}'."
            )

        return device

    def install_apk(
        self,
        apk_path: str | Path,
        serial: str,
    ) -> CommandResult:
        """Install an APK on a verified Android emulator."""

        apk_file = Path(apk_path).expanduser().resolve()

        if apk_file.suffix.lower() != ".apk":
            raise ValueError("The supplied file must have an .apk extension.")

        if not apk_file.exists():
            raise FileNotFoundError(f"APK file not found: {apk_file}")

        if not apk_file.is_file():
            raise ValueError("The supplied APK path must point to a file.")

        # Never install an APK on a physical Android device.
        self.require_emulator(serial)

        return self._run(
            "install",
            str(apk_file),
            serial=serial,
            timeout=120.0,
        )

    def uninstall_package(
        self,
        package_name: str,
        serial: str,
    ) -> CommandResult:
        """Uninstall an application from a verified Android emulator."""

        if not _PACKAGE_PATTERN.fullmatch(package_name):
            raise ValueError("Invalid Android package name.")

        # Enforce emulator-only operation.
        self.require_emulator(serial)

        return self._run(
            "uninstall",
            package_name,
            serial=serial,
            timeout=60.0,
        )

    def launch_app(
        self,
        package_name: str,
        activity_name: str,
        serial: str,
    ) -> CommandResult:
        """Launch an application on a verified Android emulator."""

        if not _PACKAGE_PATTERN.fullmatch(package_name):
            raise ValueError("Invalid Android package name.")

        if not _ACTIVITY_PATTERN.fullmatch(activity_name):
            raise ValueError("Invalid Android activity name.")

        self.require_emulator(serial)

        component = f"{package_name}/{activity_name}"

        return self._run(
            "shell",
            "am",
            "start",
            "-W",
            "-n",
            component,
            serial=serial,
            timeout=30.0,
        )

    def force_stop(
        self,
        package_name: str,
        serial: str,
    ) -> CommandResult:
        """Force-stop an application on a verified Android emulator."""

        if not _PACKAGE_PATTERN.fullmatch(package_name):
            raise ValueError("Invalid Android package name.")

        self.require_emulator(serial)

        return self._run(
            "shell",
            "am",
            "force-stop",
            package_name,
            serial=serial,
            timeout=15.0,
        )

    def get_process_id(
        self,
        package_name: str,
        serial: str,
    ) -> int | None:
        """Return the process ID of a running application, if available."""

        if not _PACKAGE_PATTERN.fullmatch(package_name):
            raise ValueError("Invalid Android package name.")

        self.require_emulator(serial)

        result = self._run(
            "shell",
            "pidof",
            package_name,
            serial=serial,
            timeout=15.0,
            check=False,
        )

        for value in result.stdout.split():
            if value.isdigit():
                return int(value)

        return None

    def get_logcat(
        self,
        serial: str,
        lines: int = 1000,
    ) -> CommandResult:
        """Retrieve a bounded number of recent Android log entries."""

        if not isinstance(lines, int) or not 1 <= lines <= 5000:
            raise ValueError("Logcat lines must be between 1 and 5000.")

        self.require_emulator(serial)

        return self._run(
            "logcat",
            "-d",
            "-t",
            str(lines),
            "-v",
            "threadtime",
            serial=serial,
            timeout=30.0,
        )
