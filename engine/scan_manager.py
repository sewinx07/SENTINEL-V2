"""Scan lifecycle orchestration used by both GUI and CLI."""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

from engine import persistence_analyzer, process_analyzer, scan_targets
from engine.hash_analyzer import HashCache
from engine.models import (
    EventRecord, ScanProgress, ScanStatus, ScanSummary, ScanType, Severity,
    new_id, utc_now,
)
from engine.risk_engine import RiskEngine
from engine.scanner import FileScanner
from engine.security_audit import SecurityAudit
from engine.yara_analyzer import YaraEngine

log = logging.getLogger(__name__)


class ScanManager:
    def __init__(self, config, repositories, *, defender=None,
                 on_progress: Callable | None = None,
                 on_finding: Callable | None = None,
                 on_summary: Callable | None = None,
                 on_notification: Callable | None = None) -> None:
        self.config = config
        self.repos = repositories
        self.defender = defender
        self.on_progress = on_progress
        self.on_finding = on_finding
        self.on_summary = on_summary
        self.on_notification = on_notification
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._lock = threading.RLock()
        self.current_scan_id: str | None = None
        self.current_type: str = ""
        self.hash_cache = HashCache(repositories.hashes,
                                    enabled=bool(config.get("scan.hash_cache", True)))
        self.risk_engine = RiskEngine()
        self._yara_engine: YaraEngine | None = None
        self._yara_checked = False

    # -------------------------------------------------------------- helpers
    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def cancel(self) -> bool:
        if self.running:
            self._cancel.set()
            return True
        return False

    def reload_yara(self) -> YaraEngine | None:
        """Discard the cached YARA engine and load the current configuration."""
        self._yara_checked = False
        self._yara_engine = None
        return self.yara_engine()

    def yara_engine(self) -> YaraEngine | None:
        if self._yara_checked:
            return self._yara_engine
        self._yara_checked = True
        if not self.config.get("scan.yara_enabled", True):
            return None
        from app import paths
        rules_dir = Path(paths.project_dir()) / str(
            self.config.get("scan.yara_rules_dir", "yara_rules"))
        engine = YaraEngine(rules_dir)
        status = engine.load()
        if status.available and status.rules_loaded:
            self._yara_engine = engine
        else:
            log.warning("YARA not active: %s", status.errors or status.import_error)
        return self._yara_engine

    def _notify(self, title: str, message: str = "", severity: str = "info") -> None:
        try:
            self.repos.notifications.add(title, message, severity)
        except Exception:
            log.exception("Could not store notification")
        if self.on_notification:
            try:
                self.on_notification(title, message, severity)
            except Exception:
                log.exception("Notification callback failed")

    def _emit_progress(self, progress: ScanProgress) -> None:
        if self.on_progress:
            try:
                self.on_progress(progress)
            except Exception:
                log.exception("Scan progress callback failed")

    def _emit_finding(self, finding) -> None:
        if self.on_finding:
            try:
                self.on_finding(finding)
            except Exception:
                log.exception("Scan finding callback failed")

    # ---------------------------------------------------------------- start
    def start(self, scan_type: str, paths: list[str | Path] | None = None,
              *, deep_include_defender: bool = False) -> tuple[bool, str]:
        with self._lock:
            if self.running:
                return False, "A scan is already running"
            scan_type = scan_type.lower()
            if scan_type not in {t.value for t in ScanType}:
                return False, f"Unknown scan type: {scan_type}"
            resolved = self._resolve_paths(scan_type, paths)
            if scan_type in {ScanType.QUICK.value, ScanType.FULL.value, ScanType.DEEP.value,
                             ScanType.CUSTOM.value} and not resolved:
                return False, "No existing scan paths were selected"
            scan_id = new_id("scan_")
            self.current_scan_id = scan_id
            self.current_type = scan_type
            self._cancel.clear()
            self.repos.scans.create(scan_id, scan_type,
                                    [str(p) for p in resolved] or [],
                                    self.config.all())
            target = self._run_file_scan if scan_type in {
                ScanType.QUICK.value, ScanType.FULL.value, ScanType.DEEP.value,
                ScanType.CUSTOM.value} else self._run_non_file_scan
            self._thread = threading.Thread(
                target=target, args=(scan_id, scan_type, resolved, deep_include_defender),
                name=f"Scan-{scan_type}", daemon=True)
            self._thread.start()
            return True, scan_id

    def start_and_wait(self, scan_type: str, paths: list[str | Path] | None = None) -> ScanSummary:
        ok, message = self.start(scan_type, paths)
        if not ok:
            raise RuntimeError(message)
        thread = self._thread
        if thread:
            thread.join()
        summary = self._last_summary if hasattr(self, "_last_summary") else None
        if summary is None:
            raise RuntimeError("Scan did not produce a summary")
        return summary

    def _resolve_paths(self, scan_type: str, paths: list[str | Path] | None) -> list[Path]:
        if scan_type == ScanType.QUICK.value or scan_type == ScanType.DEEP.value:
            if paths:
                return [scan_targets.expand_path(str(p)) for p in paths]
            return scan_targets.quick_scan_paths(self.config)
        if scan_type == ScanType.FULL.value:
            if paths:
                return [scan_targets.expand_path(str(p)) for p in paths]
            return scan_targets.full_scan_roots(self.config)
        if scan_type == ScanType.CUSTOM.value:
            return [scan_targets.expand_path(str(p)) for p in (paths or [])]
        return []

    # ------------------------------------------------------------- runners
    def _run_file_scan(self, scan_id: str, scan_type: str, paths: list[Path],
                       deep_include_defender: bool) -> None:
        summary = ScanSummary(scan_id=scan_id, scan_type=scan_type,
                              scope=[str(p) for p in paths], status=ScanStatus.RUNNING)
        started = time.monotonic()
        try:
            yara = self.yara_engine()
            scanner = FileScanner(self.config, hash_cache=self.hash_cache, yara_engine=yara)
            progress_state = {"count": 0}

            def progress_cb(progress: ScanProgress) -> None:
                progress.scan_type = scan_type
                if progress.files_scanned and progress.files_scanned % 25 == 0:
                    try:
                        self.repos.scans.update_progress(
                            scan_id, progress.files_scanned, progress.directories_scanned,
                            progress.files_skipped, progress.errors, progress.findings)
                    except Exception:
                        log.debug("Progress persistence failed", exc_info=True)
                self._emit_progress(progress)

            def finding_cb(finding) -> None:
                try:
                    self.repos.findings.add(finding, scan_id)
                except Exception:
                    log.exception("Failed to store finding")
                self._emit_finding(finding)
                progress_state["count"] += 1

            file_summary = scanner.scan(
                paths, scan_type, cancel=self._cancel, on_progress=progress_cb,
                on_finding=finding_cb, scan_id=scan_id,
                estimate=scan_type == ScanType.QUICK.value)
            summary.findings = list(file_summary.findings)
            summary.files_scanned = file_summary.files_scanned
            summary.directories_scanned = file_summary.directories_scanned
            summary.files_skipped = file_summary.files_skipped
            summary.errors = file_summary.errors
            summary.notes.extend(file_summary.notes)
            summary.checks_performed = list(file_summary.checks_performed)
            summary.checks_skipped = list(file_summary.checks_skipped)
            summary.status = file_summary.status

            if scan_type == ScanType.DEEP.value and not self._cancel.is_set():
                self._emit_progress(ScanProgress(
                    scan_type=scan_type, phase="deep analysis: processes",
                    files_scanned=summary.files_scanned,
                    directories_scanned=summary.directories_scanned,
                    findings=summary.finding_count, indeterminate=True,
                    elapsed=time.monotonic() - started))
                proc_findings, proc_notes = self._run_process_analysis(scan_id)
                summary.findings.extend(proc_findings)
                summary.checks_performed.append("process analysis")
                summary.notes.extend(proc_notes)
                if not self._cancel.is_set():
                    self._emit_progress(ScanProgress(
                        scan_type=scan_type, phase="deep analysis: persistence",
                        files_scanned=summary.files_scanned,
                        directories_scanned=summary.directories_scanned,
                        findings=summary.finding_count, indeterminate=True,
                        elapsed=time.monotonic() - started))
                    pers_findings, pers_notes = self._run_persistence_analysis(scan_id)
                    summary.findings.extend(pers_findings)
                    summary.checks_performed.append("persistence analysis")
                    summary.notes.extend(pers_notes)
                if not self._cancel.is_set():
                    self._emit_progress(ScanProgress(
                        scan_type=scan_type, phase="deep analysis: security audit",
                        files_scanned=summary.files_scanned,
                        directories_scanned=summary.directories_scanned,
                        findings=summary.finding_count, indeterminate=True,
                        elapsed=time.monotonic() - started))
                    checks = SecurityAudit(self.defender, self.config).run_all()
                    self.repos.audit.save(checks)
                    summary.checks_performed.append("security audit")
                    summary.notes.append(
                        f"Security audit: {sum(1 for c in checks if c.status == 'secure')} "
                        f"secure, {sum(1 for c in checks if c.status == 'critical')} critical, "
                        f"{sum(1 for c in checks if c.status == 'warning')} warning.")
                if deep_include_defender and self.defender and not self._cancel.is_set():
                    result = self.defender.start_scan("QuickScan")
                    summary.notes.append(
                        "Defender scan requested: " + ("accepted" if result.get("started")
                                                      else str(result.get("error"))))
                    summary.checks_performed.append("Defender scan request")
            if self._cancel.is_set():
                summary.status = ScanStatus.CANCELLED
        except Exception as exc:
            log.exception("File scan failed")
            summary.status = ScanStatus.FAILED
            summary.notes.append(f"Scan failure: {exc}")
        finally:
            self._finish(summary, started)

    def _run_non_file_scan(self, scan_id: str, scan_type: str, paths: list[Path],
                           deep_include_defender: bool) -> None:
        summary = ScanSummary(scan_id=scan_id, scan_type=scan_type, scope=[], status=ScanStatus.RUNNING)
        started = time.monotonic()
        try:
            if scan_type == ScanType.PROCESS.value:
                self._emit_progress(ScanProgress(scan_type=scan_type, phase="collecting processes",
                                                 indeterminate=True))
                findings, notes = self._run_process_analysis(scan_id)
                summary.findings.extend(findings)
                summary.notes.extend(notes)
                summary.checks_performed.append("process analysis")
                summary.files_scanned = len(process_analyzer.collect_processes(
                    hash_executables=False))
                summary.coverage = "All processes visible to the current user were inspected."
                summary.status = ScanStatus.COMPLETED
            elif scan_type == ScanType.PERSISTENCE.value:
                self._emit_progress(ScanProgress(scan_type=scan_type,
                                                 phase="collecting persistence",
                                                 indeterminate=True))
                findings, notes = self._run_persistence_analysis(scan_id)
                summary.findings.extend(findings)
                summary.notes.extend(notes)
                summary.checks_performed.append("persistence analysis")
                summary.coverage = ("Accessible Run keys, Winlogon, IFEO, Startup folders, "
                                    "scheduled tasks, services and WMI subscriptions inspected.")
                summary.status = ScanStatus.COMPLETED
            elif scan_type == ScanType.DEFENDER.value:
                if not self.defender:
                    summary.status = ScanStatus.FAILED
                    summary.notes.append("Defender integration is unavailable")
                else:
                    status = self.defender.get_status()
                    if not status.available:
                        summary.status = ScanStatus.FAILED
                        summary.notes.append(f"Defender unavailable: {status.error}")
                    else:
                        result = self.defender.start_scan("QuickScan")
                        summary.status = ScanStatus.COMPLETED if result.get("started") \
                            else ScanStatus.FAILED
                        summary.notes.append(
                            "Defender accepted the scan request; SENTINEL cannot verify "
                            "completion through this API call." if result.get("started")
                            else str(result.get("error")))
                        summary.checks_performed.append("Defender quick scan request")
                        summary.coverage = "Defender-managed scan; results appear in Windows Security."
        except Exception as exc:
            log.exception("Scan failed")
            summary.status = ScanStatus.FAILED
            summary.notes.append(str(exc))
        finally:
            self._finish(summary, started)

    def _run_process_analysis(self, scan_id: str) -> tuple[list, list[str]]:
        notes: list[str] = []
        processes = process_analyzer.collect_processes(include_cmdline=True)
        if not processes:
            return [], ["Process collection returned no data or psutil is unavailable."]
        findings = []
        for process in processes:
            process_analyzer.analyze_process(process, processes, self.risk_engine)
            for indicator in (process.risk.indicators if process.risk else []):
                from engine.models import Finding, Confidence, Severity
                evidence = indicator.get("evidence") or []
                finding = Finding(
                    rule_id=indicator.get("rule_id", "PROC_UNKNOWN"),
                    title=indicator.get("title", "Process indicator"),
                    severity=Severity.parse(indicator.get("severity")),
                    category="process",
                    description=indicator.get("description", ""),
                    path=indicator.get("path") or process.exe,
                    evidence=evidence,
                    recommendation=indicator.get("recommendation", ""),
                    confidence=Confidence.parse(indicator.get("confidence")),
                    score=int(indicator.get("score") or 0),
                    sha256=process.sha256,
                    metadata={"pid": process.pid, "process": process.name},
                    scan_id=scan_id,
                )
                findings.append(finding)
                self._emit_finding(finding)
        self.repos.findings.add_many(findings, scan_id)
        self.repos.processes.add_many(processes)
        notes.append(f"Inspected {len(processes)} processes; {len(findings)} indicators recorded.")
        notes.append("Process signatures were not verified during this pass; open Process "
                     "Explorer to verify individual images on demand.")
        return findings, notes

    def _run_persistence_analysis(self, scan_id: str) -> tuple[list, list[str]]:
        result = persistence_analyzer.collect_all()
        analyzed = persistence_analyzer.analyze(result.entries, hash_files=False,
                                                signature_check=False,
                                                risk_engine=self.risk_engine)
        self.repos.persistence.replace_all(analyzed.entries)
        self.repos.findings.add_many(analyzed.findings, scan_id)
        for finding in analyzed.findings:
            self._emit_finding(finding)
        notes = [f"Collected {len(analyzed.entries)} persistence entries from "
                 f"{len(result.sources_ok)} sources."]
        if result.sources_failed:
            notes.append("Unavailable sources: " + ", ".join(result.sources_failed))
        notes.extend(result.errors[:10])
        notes.append("Persistence entries were not modified.")
        return analyzed.findings, notes

    def _finish(self, summary: ScanSummary, started: float) -> None:
        summary.duration = round(time.monotonic() - started, 2)
        summary.finished_at = utc_now()
        try:
            self.repos.scans.finish(summary)
        except Exception:
            log.exception("Failed to finalize scan record")
        self._last_summary = summary
        self.current_scan_id = summary.scan_id
        severity = Severity.max_of([f.severity for f in summary.findings]) \
            if summary.findings else Severity.INFO
        if summary.status == ScanStatus.COMPLETED:
            self._notify(
                f"Scan complete: {summary.scan_type}",
                f"{summary.files_scanned} files, {summary.finding_count} findings, "
                f"{summary.files_skipped} skipped.",
                severity.value if summary.findings else "info")
        elif summary.status == ScanStatus.CANCELLED:
            self._notify("Scan cancelled", f"{summary.scan_type} scan stopped by user.")
        else:
            self._notify("Scan failed", "; ".join(summary.notes[:3]) or "Unknown error",
                         "high")
        if summary.findings:
            self._notify(
                f"Scan findings: {summary.finding_count}",
                f"{severity.value} highest severity. Review Scan Center results.",
                severity.value)
        if self.on_summary:
            try:
                self.on_summary(summary)
            except Exception:
                log.exception("Scan summary callback failed")
        log.info("Scan %s finished: %s, %d files, %d findings", summary.scan_id,
                 summary.status.value, summary.files_scanned, summary.finding_count)

    @property
    def last_summary(self):
        return getattr(self, "_last_summary", None)
