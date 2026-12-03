"""Background task plumbing.

Every potentially blocking UI operation runs in a QThread.  Results are
delivered through queued signals so widgets are only ever touched on the GUI
thread.  Tasks expose a threading.Event for cooperative cancellation; work
functions that cannot be safely interrupted report that through their own
progress text instead of pretending to cancel instantly.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, Callable

from PySide6.QtCore import QThread, Signal

log = logging.getLogger(__name__)

ProgressFn = Callable[[Any], None]
WorkFn = Callable[[ProgressFn, threading.Event], Any]


class TaskCancelled(RuntimeError):
    pass


class FunctionTask(QThread):
    succeeded = Signal(object)
    failed = Signal(str)
    progressed = Signal(object)

    def __init__(self, work: WorkFn, parent=None) -> None:
        super().__init__(parent)
        self._work = work
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:  # pragma: no cover - exercised through the GUI
        try:
            result = self._work(self.progressed.emit, self.cancel_event)
        except TaskCancelled:
            return
        except Exception as exc:  # broad by design: report instead of crashing UI
            log.exception("Background task failed")
            self.failed.emit(str(exc) or exc.__class__.__name__)
            return
        self.succeeded.emit(result)


def start_task(
    owner: Any,
    work: WorkFn,
    *,
    on_success: Callable[[Any], None] | None = None,
    on_error: Callable[[str], None] | None = None,
    on_progress: Callable[[Any], None] | None = None,
) -> FunctionTask:
    tasks: list[FunctionTask] = getattr(owner, "_tasks", None)
    if tasks is None:
        tasks = []
        setattr(owner, "_tasks", tasks)
    task = FunctionTask(work, owner)

    def cleanup() -> None:
        if task in tasks:
            tasks.remove(task)
        task.deleteLater()

    if on_progress is not None:
        task.progressed.connect(on_progress)
    if on_success is not None:
        task.succeeded.connect(on_success)
    if on_error is not None:
        task.failed.connect(on_error)
    task.succeeded.connect(lambda _result: cleanup())
    task.failed.connect(lambda _error: cleanup())
    tasks.append(task)
    task.start()
    return task


def cancel_tasks(owner: Any, wait_ms: int = 3000) -> None:
    for task in list(getattr(owner, "_tasks", []) or []):
        task.cancel()
        if task.isRunning():
            task.wait(wait_ms)


def active_tasks(owner: Any) -> list[FunctionTask]:
    return [t for t in (getattr(owner, "_tasks", []) or []) if t.isRunning()]
