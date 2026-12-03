"""Process activity monitoring by polling supported OS interfaces."""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from engine import process_analyzer
from engine.models import EventRecord, Severity

log = logging.getLogger(__name__)


class ProcessMonitor:
    """Detects process creation/termination via psutil polling.

    Polling can miss very short-lived processes.  Sysmon or Security 4688 audit
    events provide better coverage when available and are reported separately.
    """

    def __init__(self, config, on_event: Callable[[EventRecord], None] | None = None) -> None:
        self.config = config
        self.on_event = on_event
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._lock = threading.RLock()
        self._known: dict[int, float] = {}
        self.running = False
        self.paused = False
        self.status_message = "Stopped"
        self.events_seen = 0

    def available(self) -> bool:
        return process_analyzer.collection_available()

    def start(self) -> tuple[bool, str]:
        if not self.available():
            return False, "psutil process collection is unavailable"
        if self.running:
            return True, "Process monitoring is already running"
        self._known = self._snapshot()
        self._stop.clear()
        self._pause.clear()
        self._thread = threading.Thread(target=self._run, name="ProcessMonitor", daemon=True)
        self.running = True
        self.paused = False
        self.status_message = f"Monitoring process creation (baseline {len(self._known)} processes)"
        self._thread.start()
        log.info("Process monitoring started")
        return True, self.status_message

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=5)
        self.running = False
        self.paused = False
        self.status_message = "Stopped"
        log.info("Process monitoring stopped")

    def pause(self) -> None:
        self._pause.set()
        self.paused = True
        self.status_message = "Paused"

    def resume(self) -> None:
        self._pause.clear()
        self.paused = False
        self.status_message = "Monitoring"

    def _snapshot(self) -> dict[int, float]:
        try:
            import psutil  # type: ignore
        except Exception:
            return {}
        result: dict[int, float] = {}
        for proc in psutil.process_iter(["pid", "create_time"]):
            try:
                result[int(proc.info["pid"])] = float(proc.info["create_time"] or 0)
            except Exception:
                continue
        return result

    def _run(self) -> None:
        import psutil  # type: ignore
        interval = max(2, int(self.config.get("monitoring.process_poll_seconds", 4)))
        while not self._stop.wait(interval):
            if self._pause.is_set():
                continue
            try:
                current: dict[int, float] = {}
                new_processes = []
                for proc in psutil.process_iter(
                        ["pid", "ppid", "name", "exe", "cmdline", "username",
                         "create_time", "cpu_percent", "memory_info", "status"]):
                    try:
                        info = proc.info
                        pid = int(info.get("pid") or 0)
                        if pid <= 0:
                            continue
                        created = float(info.get("create_time") or 0)
                        current[pid] = created
                        previous = self._known.get(pid)
                        if previous is None or abs(previous - created) > 0.5:
                            new_processes.append(info)
                    except Exception:
                        continue
                terminated = [pid for pid in self._known if pid not in current]
                self._known = current
                for info in new_processes:
                    self._emit_creation(info)
                for pid in terminated[:100]:
                    event = EventRecord(
                        event_type="process_terminated", source="process_monitor",
                        severity=Severity.INFO, pid=pid,
                        name=f"PID {pid}",
                        details={"pid": pid, "note": "detected by polling"},
                        dedupe_key=f"proc_term:{pid}")
                    self._emit(event)
            except Exception as exc:
                log.warning("Process monitor poll failed: %s", exc)
                self.status_message = f"Polling error: {exc}"
        self.running = False

    def _emit_creation(self, info: dict) -> None:
        from engine.models import ProcessInfo
        memory = info.get("memory_info")
        cmdline = info.get("cmdline") or []
        process = ProcessInfo(
            pid=int(info.get("pid") or 0), ppid=int(info.get("ppid") or 0),
            name=str(info.get("name") or ""), exe=str(info.get("exe") or ""),
            cmdline=" ".join(map(str, cmdline)) if isinstance(cmdline, list) else str(cmdline),
            username=str(info.get("username") or ""),
            create_time=float(info.get("create_time") or 0),
            cpu_percent=float(info.get("cpu_percent") or 0),
            memory_mb=round(getattr(memory, "rss", 0) / (1024 * 1024), 1) if memory else 0,
            status=str(info.get("status") or ""),
        )
        assessment = process_analyzer.analyze_process(process)
        severity = assessment.level if assessment.score >= 10 else Severity.INFO
        details = {
            "pid": process.pid, "ppid": process.ppid, "exe": process.exe,
            "command_line": process.cmdline[:1000], "user": process.username,
            "risk_score": assessment.score, "risk_reasons": assessment.reasons[:6],
            "detection_source": "psutil polling",
        }
        event = EventRecord(
            event_type="process_created", source="process_monitor",
            severity=severity, pid=process.pid, name=process.name, path=process.exe,
            details=details,
            dedupe_key=f"proc_create:{process.pid}:{int(process.create_time)}")
        self._emit(event)

    def _emit(self, event: EventRecord) -> None:
        self.events_seen += 1
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                log.exception("Process event callback failed")

    def status(self) -> dict:
        return {
            "available": self.available(), "running": self.running,
            "paused": self.paused, "events_seen": self.events_seen,
            "tracked": len(self._known), "message": self.status_message,
            "coverage": "Polling detects process creation/termination; very short-lived "
                        "processes may be missed. Enable Sysmon or 4688 auditing for more.",
        }
