# SENTINEL V2

**DETECT • ANALYZE • PROTECT**

SENTINEL V2 is a Windows 10/11 desktop security analysis tool built with Python,
PySide6, SQLite and psutil. It performs read-only endpoint inspection, file and
process heuristics, persistence inventory, Microsoft Defender checks, local
monitoring, incident correlation, risk scoring, encrypted reversible quarantine,
and local report generation.

> **Important:** SENTINEL V2 is a supplementary analysis tool, not an antivirus
> product, not a real-time blocker, and not a remediation engine. It never
> uploads scanned files, never executes scanned files, and never deletes,
> terminates, disables or modifies a system component automatically. Every
> destructive operation requires explicit confirmation and is logged.

---

## 1. Requirements

- Windows 10 or Windows 11
- Python **3.12+** (the development environment used Python 3.14.3)
- Internet access is **not** required for local scans, local AI, or reporting
- Administrator rights are optional for startup, but improve process, service,
  event-log, Defender and persistence visibility

Core dependencies:

| Package | Purpose |
|---|---|
| PySide6 | Desktop interface |
| psutil | Process and system information |
| watchdog | Filesystem monitoring |
| pywin32 | Windows API, registry, services, event logs, DPAPI |
| cryptography | AES-GCM quarantine encryption |
| reportlab | Optional PDF report output |
| pytest | Test suite (development) |
| PyInstaller | Packaged build (development) |

Optional:

- `yara-python` enables YARA rule matching. If it cannot be installed,
  SENTINEL keeps working and reports YARA as unavailable.

---

## 2. Quick start

From a command prompt in the project directory:

```bat
scripts\install.bat
scripts\run.bat
```

`install.bat` creates `.venv`, installs `requirements-dev.txt`, and regenerates
the bundled SVG/PNG/ICO assets. `run.bat` launches the desktop application.

For a privileged session:

```bat
scripts\run_admin.bat
```

For an environment health check:

```bat
scripts\diagnostics.bat
```

For the test suite:

```bat
scripts\test.bat
```

For a packaged build:

```bat
scripts\build.bat
```

The build produces:

```text
dist\SENTINEL-V2\SENTINEL.exe       console CLI
dist\SENTINEL-V2\SENTINEL-GUI.exe   windowed desktop application
```

---

## 3. Desktop interface

The application contains 11 navigable pages:

| Page | What it does |
|---|---|
| **Dashboard** | Live posture summary, recent activity, risk overview |
| **Scan Center** | Quick, full, deep, custom, persistence, process and Defender scans with real progress and cancellation |
| **Findings** | Searchable detection list with evidence, severity, confidence and status |
| **Processes** | Process inventory, parent/child tree, signature and command-line indicators |
| **Persistence** | Registry Run keys, tasks, services, Startup folders and WMI indicators |
| **Monitoring** | Live filesystem, process and persistence event viewer |
| **Incidents** | Correlated events with timelines, notes and risk scoring |
| **Quarantine** | Encrypted reversible quarantine, verification, restore, permanent delete |
| **Reports** | Generate and open HTML, JSON, TXT and PDF reports |
| **Security Audit** | Read-only Defender, firewall, UAC, Secure Boot, TPM, updates and disk encryption checks |
| **Settings** | All implemented configuration sections, import/export, consent gates and diagnostics |

All long-running work runs on background threads. The UI receives queued Qt
signals; it does not poll fabricated progress values. When a total is unknown,
the interface explicitly shows indeterminate progress.

The visual system uses layered gradient surfaces, a teal accent reserved for
actions and healthy states, adaptive dark/light palettes and short Qt easing
animations: page fades, sliding notification banners, an animated posture
gauge, hover elevation on metric cards and smooth per-pixel table scrolling.
Motion never substitutes for real data or progress.

Keyboard shortcuts: `Ctrl+1` … `Ctrl+0` switch the main pages and `Ctrl+,`
opens Settings.

---

## 4. Command-line interface

The same engine is available without the GUI:

```bat
.venv\Scripts\python.exe main.py --version
.venv\Scripts\python.exe main.py --initialize
.venv\Scripts\python.exe main.py --diagnostics
.venv\Scripts\python.exe main.py --diagnostics --json

.venv\Scripts\python.exe main.py --scan-quick
.venv\Scripts\python.exe main.py --scan-full
.venv\Scripts\python.exe main.py --scan-deep
.venv\Scripts\python.exe main.py --scan-path "C:\Users\me\Downloads"
.venv\Scripts\python.exe main.py --scan-persistence
.venv\Scripts\python.exe main.py --scan-processes

.venv\Scripts\python.exe main.py --defender-scan quick
.venv\Scripts\python.exe main.py --list-scans
.venv\Scripts\python.exe main.py --report scan --report-format html
.venv\Scripts\python.exe main.py --report audit --report-format pdf
.venv\Scripts\python.exe main.py --quarantine-list
.venv\Scripts\python.exe main.py --incidents
.venv\Scripts\python.exe main.py --ai-test
.venv\Scripts\python.exe main.py --threat-intel-status
.venv\Scripts\python.exe main.py --cleanup
.venv\Scripts\python.exe main.py --gui
```

`--cancel-after SECONDS` can be used with scan commands to exercise real
cancellation.

---

## 5. Data locations

### Source checkout

Writable state stays beside the code:

```text
config\settings.json          effective settings
config\default_settings.json  shipped defaults
data\sentinel.db              SQLite evidence store
data\backups\                 database backups
logs\sentinel.log             rotating debug log
cache\                        hash cache, quarantine key
quarantine_storage\           encrypted containers and manifests
reports_output\               generated reports
```

### Frozen build

The executable may be installed in a read-only folder, so writable state moves
to:

```text
%LOCALAPPDATA%\SENTINEL_V2\
```

Bundled read-only resources (icons, default settings, synthetic YARA rule) are
read from the PyInstaller bundle.

Set `SENTINEL_HOME` to override the writable home. This is used by tests to
guarantee isolation.

---

## 6. What the scanner checks

SENTINEL reads files; it never executes them.

- File metadata, size, timestamps, attributes and extension
- SHA-256 / SHA-1 with a bounded cache
- Magic-byte file-type identification and extension mismatches
- Entropy and lightweight suspicious-content heuristics
- Suspicious or dual-use file names
- Hidden/system attributes
- PE header facts and embedded certificate presence (best effort)
- Optional YARA rules from `yara_rules\`
- User-configurable include/exclude patterns and paths
- Depth, file-count and size limits that are reported in scan coverage

A clean scan is **not** a clean bill of health. Results are evidence, not proof.
Every scan records what was scanned, what was skipped and what could not be
checked.

---

## 7. Quarantine

Quarantine is deliberately conservative:

1. Requires `confirmed=True` at the API boundary and a typed confirmation in the UI.
2. Refuses files under Windows, System32, SysWOW64, WinSxS and Program Files.
3. Refuses symbolic links and files over 4 GiB.
4. Hashes the source before and after copying.
5. Optionally encrypts with AES-GCM using a DPAPI-protected key where available.
6. Writes a JSON manifest beside the container.
7. Deletes the original only after the stored copy verifies.
8. Restore and permanent deletion each require separate confirmation.

Restored files are verified against the original SHA-256 before the record is
closed.

---

## 8. Reports

Reports are generated locally from the SQLite evidence store.

- **HTML** – self-contained, dark-themed, printable, escaped output
- **JSON** – structured data for automation
- **TXT** – plain text for tickets and terminals
- **PDF** – via ReportLab when installed

Privacy settings can mask usernames, redact paths, and remove command lines
from reports. HTML output escapes all untrusted finding text.

---

## 9. Optional network features

Both network features are **off by default** and require explicit consent.

### Local/remote AI

- Default provider is local Ollama at `http://127.0.0.1:11434`
- Remote AI requires `ai.enabled`, `ai.remote.enabled`, `ai.remote.consent`, a
  base URL, model and API key
- Only structured evidence text is sent; file contents are never uploaded
- Untrusted evidence is wrapped and labelled before analysis
- Results are advisory only and are never executed

### Threat intelligence

- Disabled unless `threat_intel.enabled`, `threat_intel.consent` and an API key are set
- Hash-only VirusTotal v3 lookups; **no file uploads**
- Responses are cached, rate-limited and fail closed

Environment variables `SENTINEL_AI_API_KEY` and `VIRUSTOTAL_API_KEY` may be used
instead of storing keys in settings.

---

## 10. Architecture

```text
main.py / gui_entry.py      CLI and windowed entry points
app/                        paths, config, logging, bootstrap, state, UI
database/                   schema, migrations, connections, repositories
engine/                     scanner, analyzers, rules, risk, correlation
monitoring/                 filesystem, process and persistence watchers
integrations/               Defender, PowerShell, Windows API, event log, TI
quarantine/                 encryption, integrity, restore, manager
reports/                    HTML, JSON, TXT, PDF and report manager
ai/                         prompts, evidence, providers, analyzer
diagnostics/                environment checks
yara_rules/                 harmless synthetic canary rule
tests/                      isolated pytest suite
scripts/                    install/run/build/diagnostics helpers
```

The engine layer is Qt-independent. UI workers call engine functions off the
UI thread and emit Qt signals only through `UiBridge`.

---

## 11. Tests

```bat
scripts\test.bat
```

The suite uses a temporary `SENTINEL_HOME` per test. It covers configuration
validation and persistence, schema integrity and backups, scanner detections
and exclusions, quarantine encryption/restore, report generation and redaction,
risk scoring, audit cancellation, integration consent gates, and YARA when the
optional module is available.

An offscreen GUI smoke test is also available:

```bat
set QT_QPA_PLATFORM=offscreen
.venv\Scripts\python.exe scripts\gui_smoke_test.py
```

Latest run: **27 passed, 1 skipped** (YARA unavailable on Python 3.14 without
Visual C++ Build Tools).

To validate the synthetic YARA rule manually:

```bat
scripts\install_yara_optional.bat
.venv\Scripts\python.exe -c "from engine.yara_analyzer import YaraEngine; from pathlib import Path; e=YaraEngine(Path('yara_rules')); print(e.load())"
```

---

## 12. Known limitations

- Not an antivirus, EDR, real-time blocker or remediation tool.
- Heuristics can produce false positives and false negatives.
- Full/deep scans are bounded by configured limits and intentionally skip
  large servicing directories; coverage is recorded in each scan.
- Defender, Secure Boot, TPM, event-log and service checks depend on Windows
  edition, policy, permissions and running services. Unavailable checks are
  labelled as such.
- YARA is optional and may require Microsoft C++ Build Tools on Python versions
  without prebuilt wheels.
- PDF reports require ReportLab.
- Remote AI and threat intelligence are advisory, opt-in, and may require
  network access and valid credentials.
- Quarantine is reversible local storage, not malware destruction.
- Packaged executables are not code-signed unless signed externally.

---

## 13. Safety summary

SENTINEL will not automatically:

- delete or terminate a file or process
- disable Defender, firewall, UAC or any security control
- upload a scanned file or raw command line to a network service
- execute a scanned file or injected rule
- claim a finding is malicious without evidence and confidence metadata

Every action that changes state is explicit, confirmed, recorded in the
database and written to `logs\sentinel.log`.
