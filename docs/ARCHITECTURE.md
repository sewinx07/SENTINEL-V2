# SENTINEL V2 architecture

## Entry points

| File | Role |
|---|---|
| `main.py` | CLI parser and console workflows |
| `gui_entry.py` | Windowed PyInstaller entry point |
| `app/ui_launcher.py` | Builds the Qt application and service graph |
| `app/bootstrap.py` | Instantiates config, DB, engine and integration services |

## Layering

```text
UI (app/ui)                  Qt widgets, pages, workers, bridge
  ↓ queued signals only
Application services (app)   config, state, bootstrap, paths, logging
  ↓ plain Python calls
Engine / monitoring          scanning, detection, correlation, risk
  ↓
Adapters                     database repositories, Windows integrations,
                             quarantine storage, report renderers, AI providers
```

The engine has no Qt dependency. This allows the same code to run in the CLI,
the GUI, pytest and the packaged executables.

## Threading model

- `BasePage.background()` creates a `QThread`/worker pair for long work.
- Workers call engine functions and emit structured progress/results.
- `UiBridge` forwards engine events to the GUI through queued Qt signals.
- Cancellation uses `threading.Event` or `callable` predicates passed into the
  engine; scans and audits stop between real units of work.
- Progress totals come from real counters. When enumeration has not completed,
  progress is explicitly indeterminate.

## Data flow

1. Config and database paths resolve from `SENTINEL_HOME`, frozen mode, or the
   source checkout.
2. `Bootstrap` creates services and repositories.
3. A scan expands its scope using `engine/scan_targets.py`.
4. `FileScanner` walks real entries and calls `FileAnalyzer` per file.
5. Findings are persisted through repositories and optionally forwarded to the UI.
6. `ScanManager` finishes the summary, computes risk and stores history.
7. `EventCorrelator` and `RiskEngine` produce incidents and security scores.
8. Reports read from repositories, apply privacy redaction and render locally.

## Database

SQLite uses WAL mode and one connection per thread. All writes use short
explicit transactions. `PRAGMA user_version` selects migrations. Repositories
return dictionaries or dataclasses and hide SQL from the rest of the app.

## Safety boundaries

- UI and CLI both require `confirmed=True` for quarantine changes.
- Critical Windows paths are rejected in `engine/scan_targets.py`.
- PowerShell commands are fixed internal strings in `integrations/powershell.py`.
- AI evidence is wrapped as untrusted in `ai/evidence_formatter.py`.
- Threat intelligence sends hashes only and is gated by enablement, consent and
  key presence.
- Report renderers escape untrusted strings before HTML/PDF output.

## Packaging

`SENTINEL.spec` creates two analyses sharing the same source tree and datas:

- console `SENTINEL.exe` from `main.py`
- windowed `SENTINEL-GUI.exe` from `gui_entry.py`

Runtime state is redirected to `%LOCALAPPDATA%\SENTINEL_V2` in frozen mode to
support read-only installations. Bundled assets are resolved through
`sys._MEIPASS`.
