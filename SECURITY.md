# Security policy and safety model

## Scope

SENTINEL V2 is a supplementary Windows security analysis tool. It reads local
state and produces evidence. It is not an antivirus engine, EDR, real-time
prevention system or remediation tool.

## Safety guarantees

The implementation enforces these boundaries:

1. **No automatic destructive action.** Quarantine, restore, permanent delete
   and any potentially disruptive operation require explicit confirmation.
2. **No execution of scanned content.** Files are opened as data only. Shell
   commands used by integrations are fixed internal strings; scanned content is
   never interpolated into a shell command.
3. **Critical paths are protected.** Quarantine refuses Windows, System32,
   SysWOW64, WinSxS and Program Files locations.
4. **No file uploads.** Optional threat intelligence sends hashes only. Remote
   AI receives structured evidence text, never file bytes.
5. **Consent gates are fail-closed.** Remote AI and threat intelligence are
   disabled unless explicitly enabled, consented and configured.
6. **Untrusted content is labelled.** Evidence passed to AI is wrapped as
   untrusted data and prompt injection is treated as suspect.
7. **Findings are claims, not verdicts.** Each finding carries severity,
   confidence, evidence, recommendation and limitations.
8. **State changes are logged.** Database records and rotating logs preserve an
   audit trail.

## Data handling

- Default storage is local: `config\settings.json`, `data\sentinel.db`, logs,
  reports and quarantine containers.
- Frozen builds use `%LOCALAPPDATA%\SENTINEL_V2`.
- Quarantine containers are AES-GCM encrypted by default, with a DPAPI-protected
  key on Windows where available.
- Report redaction can mask usernames, redact paths and omit command lines.
- API keys can be supplied through environment variables instead of settings:
  `SENTINEL_AI_API_KEY`, `VIRUSTOTAL_API_KEY`.

## Permissions

The application runs without administrator rights by default. Elevation improves
visibility into protected processes, services, registry keys, event logs and
Defender state. Elevated mode does not change the safety rules above.

## Reporting a vulnerability

If this project is published to a source host, use that host's private
vulnerability reporting channel. Otherwise, document the issue locally and give
the maintainer a written reproduction that includes:

- SENTINEL version and Windows build
- the exact CLI command or UI page and action
- redacted logs from `logs\sentinel.log`
- expected versus observed behaviour
- whether elevation, AI or threat intelligence was enabled

Please do not include real malware samples, credentials or personal data.

## Known limitations

- Detection is heuristic and can miss or misclassify content.
- Unavailable Windows checks are reported as unavailable, not secure.
- Optional YARA requires `yara-python` and may need build tools.
- Packaged binaries are not code-signed by this repository.
- A scan result is valid only for the scope and time recorded in its coverage
  statement.
