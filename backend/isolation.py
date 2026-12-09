"""Run the parsing of untrusted files in a separate, limited process.

The child gets a wall-clock timeout and (on Linux) an address-space limit. This
bounds resource use; it is not a security sandbox.
"""
from __future__ import annotations

import multiprocessing
import queue
import time

from backend.core.exceptions import AnalysisError, AnalysisTimeoutError, InvalidAPKError
from backend.utils.logger import configure_logging


def _child(channel, apk_path, settings, scan_id: str, display_name: str, mode: str = "malware") -> None:
    configure_logging(settings.log_level)
    try:
        if settings.analysis_memory_mb:
            try:
                import resource
                limit = settings.analysis_memory_mb * 1024 * 1024
                resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
            except (ImportError, ValueError, OSError):
                pass  # unsupported platform

        def progress(percent, stage):
            channel.put(("progress", percent, stage))

        if mode == "vuln":
            from backend.vuln_scanner import scanner
        else:
            from backend.casual_user import scanner
        result = scanner.scan(apk_path, settings, scan_id, display_name, progress)
        channel.put(("result", result.to_dict()))
    except InvalidAPKError as exc:
        channel.put(("invalid", str(exc)))
    except MemoryError:
        channel.put(("error", "Analysis exceeded the memory limit"))
    except Exception as exc:
        channel.put(("error", f"{type(exc).__name__}: {exc}"))


def run_isolated(apk_path, settings, scan_id: str, display_name: str, progress=None,
                 mode: str = "malware") -> dict:
    mp = multiprocessing.get_context("spawn")
    channel = mp.Queue()
    process = mp.Process(target=_child, args=(channel, apk_path, settings, scan_id, display_name, mode))
    process.start()
    deadline = time.monotonic() + settings.analysis_timeout
    try:
        while True:
            if time.monotonic() > deadline:
                raise AnalysisTimeoutError(f"Analysis exceeded {settings.analysis_timeout} seconds")
            try:
                message = channel.get(timeout=0.2)
            except queue.Empty:
                if not process.is_alive() and channel.empty():
                    raise AnalysisError(f"Analysis process ended unexpectedly (exit {process.exitcode})")
                continue
            if message[0] == "progress":
                if progress:
                    progress(message[1], message[2])
            elif message[0] == "result":
                return message[1]
            elif message[0] == "invalid":
                raise InvalidAPKError(message[1])
            else:
                raise AnalysisError(message[1])
    finally:
        process.join(timeout=5)
        if process.is_alive():
            process.kill()
            process.join()
