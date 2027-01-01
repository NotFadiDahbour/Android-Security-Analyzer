"""Check dynamic scan readiness; --prepare also roots ADB and starts Frida.

Uses only the standard library until dependency checks run. No APK is installed.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

SERVER = "/data/local/tmp/frida-server"


class CheckError(RuntimeError):
    pass


def command(args: list[str], timeout: float = 15) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                                stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CheckError(f"Could not run {args[0]}: {exc}") from exc
    if result.returncode:
        raise CheckError((result.stderr or result.stdout or f"Exit {result.returncode}").strip()[:400])
    return result.stdout.strip() or result.stderr.strip()


def select_emulator(output: str) -> str:
    devices = [line.split() for line in output.splitlines()
               if re.match(r"^emulator-\d+\s", line)]
    if len(devices) != 1:
        raise CheckError("Start exactly one Android Studio emulator and close the others. "
                         "Its AVD name does not matter. Detected: "
                         + (", ".join(d[0] for d in devices) or "none"))
    if devices[0][1] != "device":
        raise CheckError(f"{devices[0][0]} is {devices[0][1]}; wait for boot or cold boot the emulator.")
    return devices[0][0]


def sdk_path() -> Path:
    return Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
                or Path.home() / "Android" / "Sdk").expanduser()


def find_aapt2(sdk: Path) -> str:
    candidates = [(tuple(map(int, p.parent.name.split("."))), p)
                  for p in (sdk / "build-tools").glob("*/aapt2")
                  if re.fullmatch(r"\d+(\.\d+)*", p.parent.name) and os.access(p, os.X_OK)]
    found = str(max(candidates)[1]) if candidates else shutil.which("aapt2")
    if not found:
        raise CheckError("Install Android SDK Build-Tools in Android Studio's SDK Manager "
                         "and set ANDROID_HOME to the SDK folder (baseline: 36.0.0).")
    return found


def inspect(prepare: bool = False, host_only: bool = False) -> bool:
    failures = []

    def check(label, action):
        try:
            value = action()
            print(f"[OK] {label}: {value}", flush=True)
            return value
        except Exception as exc:
            failures.append(label)
            print(f"[FAIL] {label}: {exc}", flush=True)
            return None

    def python_version():
        if not (3, 10) <= sys.version_info[:2] <= (3, 14):
            raise CheckError("Use Python 3.10–3.14; the pinned Linux snapshot requires Python 3.14.")
        return sys.version.split()[0]

    check("Python", python_version)

    def dependency(module, package):
        try:
            imported = importlib.import_module(module)
            if module == "apkpilot":
                if not callable(getattr(imported, "run", None)):
                    raise ImportError("apkpilot.run missing")
                importlib.import_module("apkpilot.config")
            if module == "frida_tools":
                bridge = Path(imported.__file__).parent / "bridges/java.js"
                if not bridge.is_file():
                    raise ImportError("Frida Java bridge missing")
            return importlib.metadata.version(package)
        except Exception as exc:
            raise CheckError(f"{exc}. Install the pinned environment with ./run.sh setup-locked; "
                             "see docs/linux_setup.md for an explicit local APKPilot installation.") from exc

    for module, package in [("apkpilot", "apkpilot"), ("yaml", "PyYAML"),
                            ("uiautomator2", "uiautomator2"), ("flask", "Flask"),
                            ("androguard", "androguard"), ("yara", "yara-python"),
                            ("elftools", "pyelftools"), ("requests", "requests"),
                            ("cryptography", "cryptography"), ("lxml", "lxml")]:
        check(package, lambda m=module, p=package: dependency(m, p))
    frida_version = check("Frida client", lambda: dependency("frida", "frida"))
    check("Frida tools and Java bridge", lambda: dependency("frida_tools", "frida-tools"))
    check("Python dependency consistency", lambda: command([sys.executable, "-m", "pip", "check"], 30))
    sdk = sdk_path()
    check("Android Build-Tools", lambda: command([find_aapt2(sdk), "version"]))
    adb_candidate = sdk / "platform-tools/adb"
    adb = str(adb_candidate) if os.access(adb_candidate, os.X_OK) else shutil.which("adb")
    if adb is None:
        def missing_adb():
            raise CheckError("Install Android SDK Platform-Tools and set ANDROID_HOME, or add adb to PATH.")
        check("ADB", missing_adb)
    else:
        check("ADB", lambda: command([adb, "version"]))

    if host_only:
        print("Host checks complete; emulator and Frida server were not checked.")
        return not failures
    def emulator():
        try:
            output = command([adb, "devices"])
        except CheckError as exc:
            raise CheckError("ADB could not list devices. Run adb start-server from a normal terminal; "
                             "check SDK permissions and whether a sandbox blocks localhost:5037. "
                             + str(exc)) from exc
        return select_emulator(output)

    serial = check("Emulator", emulator) if adb else None
    if serial:
        target = [adb, "-s", serial]
        if prepare:
            check("Restart ADB as root", lambda: command(target + ["root"]))
            check("Wait for ADB", lambda: command(target + ["wait-for-device"], 30) or "connected")

        def rooted():
            if command(target + ["shell", "id", "-u"]) != "0":
                raise CheckError("ADB is not root. Run ./start-scan.sh with an AOSP or Google APIs "
                                 "image supporting adb root; Google Play images do not support it.")
            return "uid 0"

        root = check("Root access", rooted)

        def booted():
            if command(target + ["shell", "getprop", "sys.boot_completed"]) != "1":
                raise CheckError("Wait for the emulator home screen, then retry.")
            return "boot complete"

        boot = check("Android boot", booted)
        abi = check("Emulator ABI", lambda: command(target + ["shell", "getprop", "ro.product.cpu.abi"]))

        def server_version():
            try:
                version = command(target + ["shell", SERVER, "--version"])
            except CheckError as exc:
                raise CheckError(f"Install an executable frida-server for ABI {abi} at {SERVER}. "
                                 f"Match client version {frida_version}; see docs/linux_setup.md. {exc}") from exc
            if frida_version is None or version != frida_version:
                raise CheckError(f"Server {version} does not match client {frida_version}. "
                                 "Replace the server with the matching version and restart the emulator.")
            return version

        version = check("Frida server version", server_version)
        if prepare and root and boot and version and not failures:
            def start_server():
                try:
                    if command(target + ["shell", "pidof", "frida-server"]):
                        return "already running"
                except CheckError:
                    pass
                command(target + ["shell", SERVER, "-D"])
                for _ in range(10):
                    try:
                        if command(target + ["shell", "pidof", "frida-server"]):
                            return "started"
                    except CheckError:
                        pass
                    time.sleep(0.5)
                raise CheckError("frida-server did not stay running. Check the binary's ABI/version and emulator logs.")
            check("Start Frida server", start_server)

        def running():
            try:
                pid = command(target + ["shell", "pidof", "frida-server"])
                if not pid or not all(p.isdigit() for p in pid.split()):
                    raise CheckError("No server PID")
                return pid
            except CheckError as exc:
                raise CheckError("frida-server is not running. Run ./start-scan.sh.") from exc

        pid = check("Frida server process", running)
        if pid and version and frida_version:
            # Isolate potentially blocking native calls in a time-bounded process.
            probe = ("import frida, sys; d=frida.get_device(sys.argv[1], timeout=5); "
                     "p=d.query_system_parameters(); "
                     "assert p.get('access') == 'full', 'Frida does not have full access'; "
                     "d.enumerate_processes(); print('full access; process enumeration succeeded')")
            check("Frida connection", lambda: command([sys.executable, "-c", probe, serial], 15))
    if failures:
        print("Not ready. Fix the failed checks above and rerun ./run.sh doctor.")
    else:
        print("Ready. Start the dashboard with ./run.sh web.")
    return not failures


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--prepare", action="store_true", help="Restart emulator ADB as root and start Frida")
    group.add_argument("--host-only", action="store_true", help="Check host dependencies before starting an emulator")
    args = parser.parse_args(argv)
    return 0 if inspect(args.prepare, args.host_only) else 1


if __name__ == "__main__":
    raise SystemExit(main())
