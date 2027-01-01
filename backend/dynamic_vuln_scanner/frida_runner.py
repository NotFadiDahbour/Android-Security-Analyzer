"""Frida session management for passive runtime observation."""

from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path

from backend.core.exceptions import AnalysisError, ConfigurationError, MissingDependencyError
from backend.dynamic_vuln_scanner.dynamic_models import FridaEvent, FridaReport, utc_now

HOOKS_DIR = Path(__file__).resolve().parent / "hooks"

# Shared helpers available to every hook file.
# describe(args, self) returns a details object, or null to ignore the call.
_AGENT_PRELUDE = r"""
var __pending = [];
var __seen = {};
var __installed = [];
var __skipped = [];
var __busy = {};

function observe(type, className, method, argTypes, describe) {
  __pending.push(function () {
    var api = className + "." + (method === "$init" ? "<init>" : method);
    var label = api + "(" + argTypes.join(", ") + ")";
    try {
      var target = Java.use(className)[method];
      var overload = target.overload(...argTypes);
      overload.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var result = overload.call(this, ...args);
        var tid = Process.getCurrentThreadId();
        if (!__busy[tid]) {
          __busy[tid] = true;
          try {
            var details = describe(args, this, result);
            if (details) {
              var key = api + JSON.stringify(details);
              var now = Date.now();
              if (!__seen[key] || now - __seen[key] > __DEDUPE_MS__) {
                __seen[key] = now;
                send({ kind: "event", type: type, api: api, details: details });
              }
            }
          } catch (e) {
            // Observation must never break the app.
          } finally {
            delete __busy[tid];
          }
        }
        return result;
      };
      __installed.push(label);
    } catch (e) {
      __skipped.push({ hook: label, reason: String(e).slice(0, 200) });
    }
  });
}
"""

_AGENT_EPILOGUE = r"""
if (Java.available) {
  Java.perform(function () {
    __pending.forEach(function (install) { install(); });
    send({ kind: "ready", installed: __installed, skipped: __skipped });
  });
} else {
  send({ kind: "fatal", reason: "Java runtime is not available in this process" });
}
"""


def _import_frida():
    try:
        import frida
    except ImportError as exc:
        raise MissingDependencyError(
            "Frida is not installed. Run: pip install -r requirements-dynamic.txt"
        ) from exc
    return frida


def _java_bridge() -> str:
    """Frida 17 no longer bundles the Java bridge, so load the one in frida-tools."""
    try:
        import frida_tools
    except ImportError as exc:
        raise MissingDependencyError("frida-tools is not installed.") from exc
    bridge = Path(frida_tools.__file__).resolve().parent / "bridges" / "java.js"
    if not bridge.is_file():
        raise MissingDependencyError(f"Frida Java bridge not found: {bridge}")
    source = bridge.read_text(encoding="utf-8")
    return (
        "(function () {\n" + source + "\n"
        "Object.defineProperty(globalThis, 'Java', { value: bridge });\n"
        "})();\n"
    )


def build_agent(hook_names: list[str], dedupe_seconds: float = 2.0,
                credentials: dict[str, str] | None = None) -> str:
    if not hook_names:
        raise ConfigurationError("frida.hooks must list at least one hook file.")
    # Match inside the agent; never send credential values or captured content back.
    if credentials is None:
        credentials = {name: os.environ.get("APKPILOT_TEST_" + name.upper(), "")
                       for name in ("username", "password")}
    parts = [_java_bridge(), "var __testCredentials = " + json.dumps(credentials) + ";",
             _AGENT_PRELUDE.replace("__DEDUPE_MS__", str(int(dedupe_seconds * 1000)))]
    parts.append((HOOKS_DIR / "credential_helpers.js").read_text(encoding="utf-8"))
    for name in hook_names:
        path = (HOOKS_DIR / f"{name}.js").resolve()
        if path.parent != HOOKS_DIR or not path.is_file():
            raise ConfigurationError(f"Unknown hook file '{name}' in {HOOKS_DIR}")
        # Each file gets its own scope so helper names cannot collide.
        parts.append("(function () {\n" + path.read_text(encoding="utf-8") + "\n})();\n")
    parts.append(_AGENT_EPILOGUE)
    return "\n".join(parts)


class FridaRunner:
    def __init__(
        self,
        serial: str,
        package: str,
        agent_source: str,
        mode: str = "spawn",
        max_events: int = 2000,
        timeout: float = 20.0,
    ) -> None:
        self.frida = _import_frida()
        self.serial = serial
        self.package = package
        self.agent_source = agent_source
        self.max_events = max_events
        self.timeout = timeout
        self.report = FridaReport(mode=mode)
        self.pid: int | None = None
        self.spawned = False
        self._device = None
        self._session = None
        self._script = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stopping = False

    @contextmanager
    def _deadline(self):
        cancellable = self.frida.Cancellable()
        timer = threading.Timer(self.timeout, cancellable.cancel)
        timer.daemon = True
        timer.start()
        try:
            with cancellable:
                yield
        finally:
            timer.cancel()

    def connect(self) -> None:
        """Connect to the chosen emulator and confirm frida-server is running."""
        try:
            self._device = self.frida.get_device(self.serial, timeout=10)
            with self._deadline():
                params = self._device.query_system_parameters()
        except Exception as exc:
            raise AnalysisError(f"Frida cannot reach {self.serial}: {exc}") from exc
        # Without frida-server, Frida still lists the emulator but reports "jailed".
        if params.get("access") != "full":
            raise MissingDependencyError(
                f"frida-server is not running as root on {self.serial}. "
                f"Start frida-server {self.frida.__version__} and try again."
            )

    def start(self, pid: int | None = None) -> int:
        """Spawn the app (mode 'spawn') or attach to `pid` (mode 'attach')."""
        suspended = False
        try:
            with self._deadline():
                if self.report.mode == "spawn":
                    self.pid = self._device.spawn(self.package)
                    self.spawned = suspended = True
                elif pid is None:
                    raise AnalysisError(f"{self.package} is not running on {self.serial}.")
                else:
                    self.pid = pid

                self._session = self._device.attach(self.pid)
                self._session.on("detached", self._on_detached)
                self._script = self._session.create_script(self.agent_source)
                self._script.on("message", self._on_message)
                self._script.load()
                if suspended:
                    # Java hooks are installed only once the spawned app starts running.
                    self._device.resume(self.pid)
                    suspended = False

            self.report.attached_at = utc_now().isoformat()
            if not self._ready.wait(self.timeout):
                raise AnalysisError("Timed out waiting for Frida hooks to load.")
            if self.report.error:
                raise AnalysisError(self.report.error)
            if not self.report.hooks_installed:
                raise AnalysisError("No Frida hooks could be installed.")
        except Exception as exc:
            if suspended:
                try:
                    self._device.kill(self.pid)
                except Exception:
                    pass
            self.report.status = "FAILED"
            self.report.error = str(exc) or type(exc).__name__
            self.stop()
            raise AnalysisError(f"Frida failed: {self.report.error}") from exc

        self.report.status = "OBSERVED"
        return self.pid

    def stop(self) -> None:
        if self._session is None:
            return
        self._stopping = True
        try:
            if not self._session.is_detached:
                with self._deadline():
                    self._session.detach()
        except Exception:
            pass
        self._session = None
        self._script = None
        if self.report.detached_at is None:
            self.report.detached_at = utc_now().isoformat()

    def _on_detached(self, reason, crash=None) -> None:
        with self._lock:
            self.report.detached_at = utc_now().isoformat()
            self.report.detach_reason = "scan-finished" if self._stopping else str(reason)
            if not self._ready.is_set():
                self.report.error = self.report.error or f"Session detached early: {reason}"
                self._ready.set()

    def _on_message(self, message: dict, data) -> None:
        with self._lock:
            if message.get("type") == "error":
                text = str(message.get("description", "unknown script error"))
                if not self._ready.is_set():
                    self.report.error = text
                    self._ready.set()
                else:
                    self.report.hooks_skipped.append({"hook": "runtime", "reason": text[:200]})
                return
            payload = message.get("payload")
            if message.get("type") != "send" or not isinstance(payload, dict):
                return

            kind = payload.get("kind")
            if kind == "event":
                details = payload.get("details")
                if not isinstance(details, dict):
                    return
                if len(self.report.events) >= self.max_events:
                    self.report.dropped_events += 1
                    return
                self.report.events.append(FridaEvent(
                    type=str(payload.get("type", "unknown"))[:32],
                    api=str(payload.get("api", "unknown"))[:200],
                    timestamp=utc_now().isoformat(),
                    details=_clean(details),
                ))
            elif kind == "ready":
                self.report.hooks_installed = [str(h) for h in payload.get("installed", [])]
                self.report.hooks_skipped = [d for d in payload.get("skipped", []) if isinstance(d, dict)]
                self._ready.set()
            elif kind == "fatal":
                self.report.error = str(payload.get("reason", "fatal agent error"))
                self._ready.set()


def _clean(details: dict) -> dict:
    """Keep only short scalar values from the instrumented process."""
    clean = {}
    for key, value in list(details.items())[:10]:
        if isinstance(value, str):
            value = value[:300]
        elif value is not None and not isinstance(value, (bool, int, float)):
            value = json.dumps(value)[:300]
        clean[str(key)[:40]] = value
    return clean
