# SENTINEL V2 user guide

## First launch

1. Run `scripts\run.bat`, or the packaged `SENTINEL-GUI.exe`.
2. Open **Settings** and review scan paths, monitoring paths, exclusions and
   privacy options.
3. Run **Diagnostics** from Settings or `scripts\diagnostics.bat`.
4. Start with a **Quick Scan** on your Downloads, Desktop and Startup folders.

Administrator privileges are optional. Use `scripts\run_admin.bat` when you want
deeper process, service, registry and Defender visibility.

## Scan types

| Type | Use |
|---|---|
| Quick | Common user-writable locations; fast routine check |
| Full | Configured full roots, typically the system drive, with servicing directories skipped |
| Deep | Full scope plus more aggressive heuristics and broader checking |
| Custom | Paths you choose explicitly |
| Persistence | Registry Run keys, tasks, services, Startup folders and WMI indicators |
| Processes | Running processes, parent/child relationships and indicator analysis |
| Defender | Read-only Defender status or an explicit Defender quick/full scan |

Every scan shows what it actually did. `files_skipped`, `errors`, `notes` and
`coverage` are part of the result. Use **Cancel** at any time; cancellation is
honest and preserves partial results.

## Understanding findings

A finding is evidence requiring review, not a verdict.

- **Severity** — potential impact if the indicator is real
- **Confidence** — how strong the observed evidence is
- **Score** — contribution to the overall risk model
- **Evidence** — the exact observations that triggered the rule
- **Recommendation** — a suggested review step, not an automatic action

High severity does not prove compromise. Low severity does not prove safety.
Correlate findings with process, persistence and event evidence on the Incidents
page.

## Incidents and risk

The correlator groups related events into incidents and builds a timeline. Risk
scoring combines the strongest indicator with corroborating evidence and
publishes limitations alongside the result. An empty finding list is never
presented as proof of a clean system.

## Monitoring

The Monitoring page starts file, process and persistence watchers. Events are
stored locally up to the configured limit. Monitoring is detection only; it does
not block file writes, process creation or persistence changes.

Use **Settings → Monitoring** to set watched paths, poll intervals, event limits
and ignore patterns.

## Quarantine

Use quarantine only after reviewing a finding and its evidence.

1. Select a file and choose **Quarantine**.
2. Read the warning and type the required confirmation phrase.
3. SENTINEL hashes, copies, verifies, optionally encrypts, then removes the original.
4. Use **Verify** at any time to check the stored container.
5. Use **Restore** if the file was safe or needed; the original hash is checked.
6. Use **Delete permanently** only when you are certain the file is not needed.

SENTINEL refuses to quarantine files in critical Windows and Program Files
locations. Restoration is never automatic.

## Reports

Open **Reports**, choose the report type and format, then generate. Reports are
saved under `reports_output\` in source mode or `%LOCALAPPDATA%\SENTINEL_V2\reports_output\`
in packaged mode.

- HTML — printable, self-contained and safe against embedded markup
- JSON — structured for automation
- TXT — concise plain text
- PDF — available when ReportLab is installed

Review **Settings → Privacy** before sharing reports. Username masking, path
redaction and command-line removal are available.

## Security audit

The audit page performs read-only checks and shows source, evidence and status
for each result. If Windows or policy prevents a check, it is marked
**unavailable** — never silently treated as secure.

## Optional AI and threat intelligence

Both are disabled by default.

- Local AI uses Ollama on `127.0.0.1:11434` and never leaves the machine.
- Remote AI requires explicit enablement and consent and sends only structured
  evidence text, never file contents.
- Threat intelligence requires explicit enablement and consent and sends only
  SHA-256 hashes to VirusTotal. No files are uploaded.

AI output is advisory. Do not execute commands or delete files solely because
an AI suggested it.

## Troubleshooting

| Symptom | Action |
|---|---|
| YARA shows unavailable | Install `yara-python` with `scripts\install_yara_optional.bat` or accept degraded mode |
| PDF unavailable | Install ReportLab via `requirements.txt` |
| Defender checks unavailable | Check Windows edition, policy, service state and elevation |
| No process details | Run elevated |
| Scan is slow | Narrow scope, set file limits/depth, review exclusions |
| Report looks empty | Confirm a scan/audit/incident exists for that report type |
| App will not start | Run `scripts\diagnostics.bat` and inspect `logs\sentinel.log` |

## Safety reminders

SENTINEL does not automatically clean infections. It does not disable security
controls, terminate processes, upload files or execute findings. Keep your
antivirus, firewall, updates and backups under your own control.
