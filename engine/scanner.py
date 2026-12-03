"""Cancellable, access-safe filesystem scanner.

Progress is derived from real counters.  When an accurate total is unknown the
progress is marked indeterminate rather than simulated.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from engine import scan_targets
from engine.file_analyzer import FileAnalyzer
from engine.hash_analyzer import HashCache
from engine.models import (
    Finding, ScanProgress, ScanStatus, ScanSummary, ScanType, new_id, utc_now,
)
from engine.yara_analyzer import YaraEngine

log = logging.getLogger(__name__)

ProgressCallback = Callable[[ScanProgress], None]
FindingCallback = Callable[[Finding], None]


class FileScanner:
    def __init__(self, config, *, hash_cache: HashCache | None = None,
                 yara_engine: YaraEngine | None = None) -> None:
        self.config = config
        self.hash_cache = hash_cache
        self.yara_engine = yara_engine
        self.max_files = int(config.get("scan.max_files", 0) or 0)
        self.max_depth = int(config.get("scan.max_depth", 0) or 0)
        self.follow_symlinks = bool(config.get("scan.follow_symlinks", False))
        self.include_hidden = bool(config.get("scan.include_hidden", True))

    def estimate_total(self, paths: Iterable[Path], time_budget: float = 2.5,
                       cancel: threading.Event | None = None) -> int | None:
        """Best-effort file count within a short time budget; None if incomplete."""
        deadline = time.monotonic() + max(0.2, time_budget)
        count = 0
        seen_links: set[str] = set()
        for root in paths:
            if not root.exists():
                continue
            if root.is_file():
                count += 1
                continue
            stack = [(root, 0)]
            while stack:
                if time.monotonic() > deadline or (cancel and cancel.is_set()):
                    return None
                directory, depth = stack.pop()
                if self.max_depth and depth > self.max_depth:
                    continue
                try:
                    with os.scandir(directory) as iterator:
                        for entry in iterator:
                            try:
                                if entry.is_symlink():
                                    continue
                                if entry.is_dir(follow_symlinks=False):
                                    if scan_targets.should_skip_dir(
                                            entry.name, Path(entry.path), self.config,
                                            full_scan=True):
                                        continue
                                    stack.append((Path(entry.path), depth + 1))
                                elif entry.is_file(follow_symlinks=False):
                                    count += 1
                            except OSError:
                                continue
                except OSError:
                    continue
        return count

    def scan(self, paths: list[Path], scan_type: str = ScanType.CUSTOM.value,
             *, cancel: threading.Event | None = None,
             on_progress: ProgressCallback | None = None,
             on_finding: FindingCallback | None = None,
             scan_id: str | None = None,
             estimate: bool = False) -> ScanSummary:
        cancel = cancel or threading.Event()
        summary = ScanSummary(scan_id=scan_id or new_id(), scan_type=scan_type,
                              scope=[str(p) for p in paths],
                              status=ScanStatus.RUNNING)
        summary.checks_performed = ["file metadata", "SHA256/SHA1 hashing",
                                    "file signature identification", "heuristics"]
        if self.yara_engine is not None and self.config.get("scan.yara_enabled", True):
            if self.yara_engine.status.available and self.yara_engine.status.rules_loaded:
                summary.checks_performed.append("YARA")
            else:
                summary.checks_skipped.append(
                    "YARA: " + (self.yara_engine.status.import_error or
                                "; ".join(self.yara_engine.status.errors) or
                                "no rules loaded"))
        analyzer = FileAnalyzer(self.config, self.hash_cache, self.yara_engine)
        progress = ScanProgress(scan_type=scan_type, phase="enumerating",
                                indeterminate=True)
        if estimate:
            total = self.estimate_total(paths, cancel=cancel)
            if total is not None:
                progress.total_estimate = total
                progress.indeterminate = total == 0
        started = time.monotonic()
        last_emit = 0.0
        skipped_roots: list[str] = []
        full_scan = scan_type in {ScanType.FULL.value, ScanType.DEEP.value}
        try:
            for root in paths:
                if cancel.is_set():
                    break
                if not root.exists():
                    summary.errors += 1
                    summary.notes.append(f"Scope does not exist: {root}")
                    continue
                if root.is_file():
                    self._handle_file(root, analyzer, summary, progress, cancel,
                                      on_finding)
                    continue
                stack: list[tuple[Path, int]] = [(root, 0)]
                while stack and not cancel.is_set():
                    directory, depth = stack.pop()
                    try:
                        with os.scandir(directory) as iterator:
                            entries = list(iterator)
                    except (PermissionError, OSError) as exc:
                        summary.errors += 1
                        skipped_roots.append(f"{directory}: {exc}")
                        continue
                    progress.directories_scanned += 1
                    dirs_to_visit: list[tuple[Path, int]] = []
                    for entry in entries:
                        if cancel.is_set():
                            break
                        path = Path(entry.path)
                        try:
                            is_link = entry.is_symlink()
                            if is_link and not self.follow_symlinks:
                                progress.files_skipped += 1
                                continue
                            if entry.is_dir(follow_symlinks=self.follow_symlinks):
                                if self.max_depth and depth + 1 > self.max_depth:
                                    progress.files_skipped += 1
                                    continue
                                if scan_targets.should_skip_dir(
                                        entry.name, path, self.config, full_scan=full_scan):
                                    progress.files_skipped += 1
                                    continue
                                if scan_targets.is_excluded(path, self.config):
                                    progress.files_skipped += 1
                                    continue
                                dirs_to_visit.append((path, depth + 1))
                            elif entry.is_file(follow_symlinks=self.follow_symlinks):
                                self._handle_file(path, analyzer, summary, progress,
                                                  cancel, on_finding)
                        except OSError as exc:
                            summary.errors += 1
                            if len(summary.notes) < 100:
                                summary.notes.append(f"{path}: {exc}")
                        if self.max_files and progress.files_scanned >= self.max_files:
                            summary.notes.append(
                                f"File limit reached ({self.max_files}); scan stopped early.")
                            stack.clear()
                            dirs_to_visit.clear()
                            break
                        now = time.monotonic()
                        if now - last_emit > 0.25:
                            last_emit = now
                            progress.elapsed = now - started
                            progress.phase = "scanning"
                            progress.current_path = str(path)
                            _emit(on_progress, progress)
                    # Depth-first, deterministic enough without sorting huge dirs.
                    stack.extend(reversed(dirs_to_visit))
            if cancel.is_set():
                summary.status = ScanStatus.CANCELLED
                summary.notes.append("Scan cancelled by user.")
            else:
                summary.status = ScanStatus.COMPLETED
        except Exception as exc:
            log.exception("Unhandled scanner error")
            summary.status = ScanStatus.FAILED
            summary.notes.append(f"Scanner failure: {exc}")
        finally:
            elapsed = time.monotonic() - started
            summary.duration = round(elapsed, 2)
            summary.finished_at = utc_now()
            summary.files_scanned = progress.files_scanned
            summary.directories_scanned = progress.directories_scanned
            summary.files_skipped = progress.files_skipped
            summary.coverage = (
                f"Scanned {summary.files_scanned} files in "
                f"{summary.directories_scanned} directories across "
                f"{len(paths)} scope root(s); {summary.files_skipped} entries skipped; "
                f"{summary.errors} errors. This is not a whole-disk guarantee.")
            if skipped_roots:
                summary.notes.extend(skipped_roots[:20])
            progress.phase = summary.status.value
            progress.elapsed = elapsed
            progress.current_path = ""
            _emit(on_progress, progress)
        return summary

    def _handle_file(self, path: Path, analyzer: FileAnalyzer, summary: ScanSummary,
                     progress: ScanProgress, cancel: threading.Event,
                     on_finding: FindingCallback | None) -> None:
        if cancel.is_set():
            return
        if scan_targets.is_excluded(path, self.config):
            progress.files_skipped += 1
            return
        try:
            st = path.stat()
        except OSError as exc:
            summary.errors += 1
            if len(summary.notes) < 100:
                summary.notes.append(f"{path}: {exc}")
            return
        if not self.include_hidden and getattr(st, "st_file_attributes", 0) & 0x2:
            progress.files_skipped += 1
            return
        progress.files_scanned += 1
        progress.current_path = str(path)
        analysis = analyzer.analyze(path, cancel=cancel.is_set)
        if analysis.errors:
            summary.errors += len(analysis.errors)
        if analysis.skipped:
            progress.files_skipped += 1
        for finding in analysis.findings:
            finding.scan_id = summary.scan_id
            summary.findings.append(finding)
            progress.findings = len(summary.findings)
            if on_finding:
                try:
                    on_finding(finding)
                except Exception:
                    log.exception("Finding callback failed")


def _emit(callback: ProgressCallback | None, progress: ScanProgress) -> None:
    if callback is None:
        return
    try:
        callback(progress)
    except Exception:
        log.exception("Progress callback failed")


def scan_paths(config, paths: list[str | Path], scan_type: str = "custom",
               **kwargs) -> ScanSummary:
    """Convenience function used by the CLI and tests."""
    yara_engine = None
    if config.get("scan.yara_enabled", True):
        from app import paths as app_paths
        rules_dir = Path(app_paths.project_dir()) / str(
            config.get("scan.yara_rules_dir", "yara_rules"))
        engine = YaraEngine(rules_dir)
        status = engine.load()
        if status.available and status.rules_loaded:
            yara_engine = engine
    scanner = FileScanner(config, yara_engine=yara_engine)
    return scanner.scan([Path(p) for p in paths], scan_type, **kwargs)
