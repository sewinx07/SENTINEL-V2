"""SENTINEL V2 command-line entry point.

Examples:
  python main.py --initialize
  python main.py --diagnostics
  python main.py --scan-quick
  python main.py --scan-path "C:\\Users\\me\\Downloads"
  python main.py --scan-persistence
  python main.py --version
  python main.py --gui
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel", description="SENTINEL V2 — local Windows security analysis")
    parser.add_argument("--version", action="store_true", help="Print version and exit")
    parser.add_argument("--initialize", action="store_true",
                        help="Create the database, settings and directories")
    parser.add_argument("--diagnostics", action="store_true", help="Run environment diagnostics")
    parser.add_argument("--json", action="store_true", help="Emit JSON where supported")
    parser.add_argument("--scan-quick", action="store_true", help="Run a quick scan")
    parser.add_argument("--scan-full", action="store_true", help="Run a full scan")
    parser.add_argument("--scan-deep", action="store_true", help="Run a deep scan")
    parser.add_argument("--scan-persistence", action="store_true", help="Inventory persistence")
    parser.add_argument("--scan-processes", action="store_true", help="Analyze processes")
    parser.add_argument("--scan-path", action="append", default=[], metavar="PATH",
                        help="Scan a custom path (repeatable)")
    parser.add_argument("--defender-scan", choices=["quick", "full"], default=None,
                        help="Request a Defender scan after explicit CLI invocation")
    parser.add_argument("--cancel-after", type=float, default=None,
                        help="Cancel a scan after N seconds (testing)")
    parser.add_argument("--report", choices=["scan", "audit", "incident", "persistence",
                                             "process", "monitoring", "security_score"],
                        default=None, help="Generate a report from stored data")
    parser.add_argument("--report-format", choices=["html", "json", "txt", "pdf"],
                        default="html", help="Report format (default: html)")
    parser.add_argument("--report-id", default=None, help="Scan or incident identifier")
    parser.add_argument("--list-scans", action="store_true", help="List recent scans")
    parser.add_argument("--quarantine-list", action="store_true", help="List quarantined files")
    parser.add_argument("--incidents", action="store_true", help="List incidents")
    parser.add_argument("--ai-test", action="store_true", help="Test the configured AI provider")
    parser.add_argument("--threat-intel-status", action="store_true",
                        help="Show threat intelligence configuration")
    parser.add_argument("--cleanup", action="store_true", help="Apply database retention policy")
    parser.add_argument("--gui", action="store_true", help="Launch the desktop interface")
    return parser


def _print_summary(summary, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps({
            "scan_id": summary.scan_id, "scan_type": summary.scan_type,
            "status": summary.status.value, "files_scanned": summary.files_scanned,
            "directories_scanned": summary.directories_scanned,
            "files_skipped": summary.files_skipped, "errors": summary.errors,
            "findings": summary.finding_count, "duration": summary.duration,
            "severity_counts": summary.severity_counts(), "notes": summary.notes,
            "coverage": summary.coverage,
        }, indent=2))
        return
    print()
    print("=" * 64)
    print(f"Scan {summary.scan_id} ({summary.scan_type}) — {summary.status.value}")
    print("=" * 64)
    print(f"Files scanned      : {summary.files_scanned}")
    print(f"Directories        : {summary.directories_scanned}")
    print(f"Files skipped      : {summary.files_skipped}")
    print(f"Errors             : {summary.errors}")
    print(f"Findings           : {summary.finding_count}")
    print(f"Duration           : {summary.duration}s")
    counts = summary.severity_counts()
    if any(counts.values()):
        print("Severity breakdown : " + ", ".join(
            f"{k}={v}" for k, v in counts.items() if v))
    if summary.coverage:
        print(f"Coverage           : {summary.coverage}")
    for note in summary.notes[:10]:
        print(f"  note: {note}")
    for finding in summary.findings[:20]:
        print(f"  [{finding.severity.value.upper()}] {finding.title} — {finding.path}")


def _run_scan(services, args, scan_type: str, paths=None) -> int:
    manager = services.scan_manager

    last = {"phase": "", "count": -1}

    def on_progress(progress):
        if args.json:
            return
        bucket = progress.files_scanned // 500
        if progress.phase != last["phase"] or bucket != last["count"]:
            last["phase"] = progress.phase
            last["count"] = bucket
            suffix = f" ({progress.total_estimate} estimated)" \
                if progress.total_estimate else ""
            print(f"[{progress.phase}] files={progress.files_scanned}{suffix} "
                  f"dirs={progress.directories_scanned} findings={progress.findings}")

    def on_finding(finding):
        if args.json:
            return
        print(f"  [{finding.severity.value.upper()}] {finding.title} — "
              f"{finding.path or '(no path)'}")

    def on_summary(summary):
        pass

    manager.on_progress = on_progress
    manager.on_finding = on_finding
    manager.on_summary = on_summary

    ok, message = manager.start(scan_type, paths)
    if not ok:
        print(f"Cannot start scan: {message}", file=sys.stderr)
        return 2
    import time
    deadline = time.monotonic() + args.cancel_after if args.cancel_after else None
    while manager.running:
        if deadline and time.monotonic() >= deadline:
            manager.cancel()
            deadline = None
        time.sleep(0.2)
    thread = getattr(manager, "_thread", None)
    if thread:
        thread.join()
    summary = manager.last_summary
    if summary is None:
        print("Scan produced no summary", file=sys.stderr)
        return 3
    _print_summary(summary, args.json)
    if args.report:
        result = services.reports.generate(args.report, args.report_format,
                                           summary.scan_id)
        print(f"Report written: {result.path}")
    return 0 if summary.status.value == "completed" else 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.version:
        from app.version import version_string
        print(version_string())
        return 0

    if args.gui:
        from app.ui_launcher import launch_gui
        return launch_gui()

    from app.bootstrap import Bootstrap
    try:
        services = Bootstrap().initialize()
    except Exception as exc:
        print(f"SENTINEL could not initialize: {exc}", file=sys.stderr)
        return 4

    try:
        if args.initialize:
            info = services.db.integrity_check()
            print(f"Initialized SENTINEL at {services.db.path}")
            print(f"Schema version: {info.get('version')}")
            print(f"Database OK: {info.get('ok')}")
            return 0 if info.get("ok") else 1
        if args.diagnostics:
            from diagnostics.diagnostics_report import (
                collect_diagnostics, format_diagnostics_text,
            )
            report = collect_diagnostics()
            if args.json:
                print(json.dumps(report, indent=2, default=str))
            else:
                print(format_diagnostics_text(report))
            return 0 if report["summary"].get("error", 0) == 0 else 1
        if args.list_scans:
            scans = services.repositories.scans.list(limit=50)
            if args.json:
                print(json.dumps(scans, indent=2, default=str))
            else:
                if not scans:
                    print("No scans recorded.")
                for scan in scans:
                    print(f"{scan.get('started_at','')}  {scan.get('scan_type',''):12} "
                          f"{scan.get('status',''):10}  files={scan.get('files_scanned',0)} "
                          f"findings={scan.get('findings_count',0)}  id={scan.get('id')}")
            return 0
        if args.quarantine_list:
            records = services.quarantine.list(include_restored=True)
            if args.json:
                print(json.dumps(records, indent=2, default=str))
            else:
                if not records:
                    print("Quarantine is empty.")
                for r in records:
                    print(f"{r.get('quarantined_at','')} [{r.get('status')}] "
                          f"{r.get('original_path')} sha256={str(r.get('sha256',''))[:16]}")
            return 0
        if args.incidents:
            incidents = services.repositories.incidents.list(limit=100)
            if args.json:
                print(json.dumps(incidents, indent=2, default=str))
            else:
                if not incidents:
                    print("No incidents recorded.")
                for inc in incidents:
                    print(f"{inc.get('created_at','')} [{inc.get('severity')}] "
                          f"{inc.get('status')} {inc.get('title')} id={inc.get('id')}")
            return 0
        if args.ai_test:
            result = services.ai.test_provider()
            print(json.dumps(result, indent=2, default=str))
            return 0 if result.get("ok") else 1
        if args.threat_intel_status:
            print(json.dumps(services.threat_intel.status(), indent=2, default=str))
            return 0
        if args.cleanup:
            removed = services.db.cleanup(
                int(services.config.get("database.retention_days", 180)),
                int(services.config.get("monitoring.max_events", 5000)))
            print(json.dumps(removed, indent=2))
            return 0
        if args.report:
            try:
                result = services.reports.generate(args.report, args.report_format,
                                                   args.report_id)
            except Exception as exc:
                print(f"Report failed: {exc}", file=sys.stderr)
                return 1
            print(f"Report written: {result.path}")
            return 0

        if args.scan_quick:
            return _run_scan(services, args, "quick")
        if args.scan_full:
            return _run_scan(services, args, "full")
        if args.scan_deep:
            return _run_scan(services, args, "deep")
        if args.scan_persistence:
            return _run_scan(services, args, "persistence")
        if args.scan_processes:
            return _run_scan(services, args, "process")
        if args.scan_path:
            return _run_scan(services, args, "custom", args.scan_path)
        if args.defender_scan:
            result = services.defender.start_scan(
                "QuickScan" if args.defender_scan == "quick" else "FullScan")
            print(json.dumps(result, indent=2))
            return 0 if result.get("started") else 1
        parser.print_help()
        return 0
    finally:
        services.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
