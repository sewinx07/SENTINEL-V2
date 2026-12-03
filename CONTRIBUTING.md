# Contributing to SENTINEL V2

## Development setup

```bat
scripts\install.bat
scripts\test.bat
scripts\diagnostics.bat
scripts\run.bat
```

Use the project virtual environment for every command:

```bat
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m compileall -q app ai database diagnostics engine integrations quarantine reports scripts tests main.py
```

Add optional YARA only if you have a wheel or the Microsoft C++ Build Tools:

```bat
scripts\install_yara_optional.bat
```

## Code layout

- `app/` — CLI-facing application services, config, logging and Qt UI
- `engine/` — Qt-independent analysis, scanning, risk and correlation
- `database/` — SQLite schema, migrations and repositories
- `monitoring/` — background watchers
- `integrations/` — Windows, Defender, PowerShell and threat-intelligence adapters
- `quarantine/` — encryption, verification and reversible storage
- `reports/` — report builders and renderers
- `ai/` — advisory AI providers and evidence formatting
- `tests/` — isolated pytest suite

Keep the engine free of Qt imports. UI code must call engine work through
`BasePage.background()` and receive results through `UiBridge` signals.

## Safety rules for changes

Any pull request or local change must preserve these rules:

- No automatic delete, terminate, disable, upload or execute behaviour.
- Destructive operations require explicit confirmation and typed UI confirmation.
- Critical Windows and Program Files paths remain protected from quarantine.
- No fabricated progress, findings, results, or capability claims.
- Network features remain opt-in, consented and fail-closed.
- Unavailable dependencies and capabilities must be surfaced honestly.
- Scanned content must never be interpolated into a shell command.
- Findings must include evidence, severity, confidence and limitations.

## Adding a detection rule

1. Add the rule to `engine/detection_rules.py` or an analyzer under `engine/`.
2. Use harmless synthetic test data in `tests/`.
3. Include a clear `rule_id`, title, description, evidence, recommendation,
   confidence and score.
4. State limitations; do not label a heuristic as proof of compromise.
5. Add a test that asserts the finding and a negative test where practical.

## Adding a setting

1. Add the key to `ConfigManager.DEFAULTS`.
2. Add validation/clamping in `_validate()`.
3. Mirror the key in `config/default_settings.json`.
4. Add a field to `app/ui/pages/settings.py` with an honest label and tooltip.
5. Test persistence and invalid-value handling.

## Tests and verification

Every test runs with its own `SENTINEL_HOME`. Never point a test at the real
project database or user profile.

Before declaring work complete, run:

```bat
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m compileall -q app ai database diagnostics engine integrations quarantine reports scripts tests main.py
.venv\Scripts\python.exe main.py --diagnostics --json
scripts\build.bat
```

Then launch both packaged executables and verify a synthetic scan and report.

## Style

- Python 3.12+ syntax and type hints where useful
- Prefer explicit named functions over clever dynamic dispatch
- Keep user-facing strings ASCII-friendly for CLI output
- Log failures with context; do not silently degrade
- Update `DEVELOPMENT_PROGRESS.md` with what was actually tested and what
  remains limited
