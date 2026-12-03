"""Read-only Windows security posture audit.

Each check reports its own status and the evidence used.  Unavailable checks are
explicitly marked; SENTINEL never invents results and never changes settings.
"""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable

from engine.models import AuditCheck, Severity
from integrations import defender as defender_module
from integrations import powershell

log = logging.getLogger(__name__)

try:
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore


class SecurityAudit:
    def __init__(self, defender: defender_module.DefenderIntegration | None = None,
                 config=None) -> None:
        self.defender = defender or defender_module.DefenderIntegration()
        self.config = config
        self._defender_status = None

    def run_all(self, progress: Callable[[str, int, int], None] | None = None,
                cancel: Callable[[], bool] | None = None) -> list[AuditCheck]:
        """Run every audit check, optionally stopping between checks.

        ``cancel`` is polled before each check so a caller can stop promptly
        without inventing a partial result.  Checks that already completed are
        still returned; callers decide whether to persist them.
        """
        checks: list[AuditCheck] = []
        methods = [
            self.check_defender,
            self.check_firewall,
            self.check_uac,
            self.check_secure_boot,
            self.check_tpm,
            self.check_updates,
            self.check_disk_encryption,
            self.check_defender_exclusions,
            self.check_third_party_av,
        ]
        for index, method in enumerate(methods, 1):
            if cancel is not None and cancel():
                break
            if progress:
                try:
                    progress(method.__name__.replace("check_", "").replace("_", " ").title(),
                             index, len(methods))
                except Exception:
                    pass
            try:
                check = method()
            except Exception as exc:
                log.exception("Audit check %s crashed", method.__name__)
                check = AuditCheck(
                    check_id=method.__name__.replace("check_", ""),
                    name=method.__name__.replace("check_", "").replace("_", " ").title(),
                    status="unknown", severity=Severity.MEDIUM,
                    explanation=f"Audit check could not complete: {exc}",
                    evidence=[str(exc)], recommendation="Review application logs.",
                    source="SENTINEL audit", available=False)
            if isinstance(check, list):
                checks.extend(check)
            else:
                checks.append(check)
        return checks

    # ------------------------------------------------------------- Defender
    def check_defender(self) -> list[AuditCheck]:
        status = self.defender.get_status()
        self._defender_status = status
        if not status.available:
            return [AuditCheck(
                check_id="defender", name="Microsoft Defender",
                status="unavailable", severity=Severity.MEDIUM,
                explanation="Microsoft Defender status could not be queried. A third-party "
                            "antivirus may be managing protection, or the cmdlets are blocked.",
                evidence=[status.error or "Get-MpComputerStatus unavailable"],
                recommendation="Check Windows Security to confirm your antivirus status.",
                source="Get-MpComputerStatus", available=False, privilege="standard")]
        checks: list[AuditCheck] = []
        realtime = status.realtime_enabled
        checks.append(AuditCheck(
            check_id="defender_realtime", name="Defender real-time protection",
            status="secure" if realtime else "critical" if realtime is False else "unknown",
            severity=Severity.CRITICAL,
            explanation=("Real-time protection is enabled."
                         if realtime else
                         "Real-time protection is disabled or could not be confirmed."),
            evidence=[f"RealTimeProtectionEnabled: {realtime}",
                      f"AntivirusEnabled: {status.antivirus_enabled}",
                      f"AMServiceEnabled: {status.am_running}"],
            recommendation="Enable real-time protection in Windows Security if this is unexpected.",
            source="Get-MpComputerStatus", available=True, privilege="standard"))
        checks.append(AuditCheck(
            check_id="defender_antivirus", name="Defender antivirus engine",
            status="secure" if status.antivirus_enabled else "critical"
            if status.antivirus_enabled is False else "unknown",
            severity=Severity.CRITICAL,
            explanation=("The Defender antivirus engine reports enabled."
                         if status.antivirus_enabled else
                         "The Defender antivirus engine is disabled or not reported."),
            evidence=[f"AntivirusEnabled: {status.antivirus_enabled}",
                      f"AMEngineVersion: {status.engine_version or 'unknown'}"],
            recommendation="If a third-party antivirus is installed, confirm it is active.",
            source="Get-MpComputerStatus", available=True, privilege="standard"))
        age = status.signature_age_days
        sig_status = "unknown"
        if age is not None:
            sig_status = "secure" if age <= 3 else "warning" if age <= 14 else "critical"
        checks.append(AuditCheck(
            check_id="defender_signatures", name="Defender signature freshness",
            status=sig_status, severity=Severity.HIGH,
            explanation=(f"Signatures are approximately {age} days old." if age is not None
                         else "Signature age could not be determined."),
            evidence=[f"Version: {status.signature_version or 'unknown'}",
                      f"Updated: {status.signature_updated or 'unknown'}",
                      f"Age (days): {age}"],
            recommendation="Update Defender signatures from Windows Security.",
            source="Get-MpComputerStatus", available=age is not None,
            privilege="standard"))
        if status.tamper_protection is not None:
            checks.append(AuditCheck(
                check_id="defender_tamper", name="Defender tamper protection",
                status="secure" if status.tamper_protection else "warning",
                severity=Severity.MEDIUM,
                explanation=("Tamper protection is enabled." if status.tamper_protection
                             else "Tamper protection is disabled, allowing security settings "
                                  "to be changed by other software."),
                evidence=[f"IsTamperProtected: {status.tamper_protection}"],
                recommendation="Enable tamper protection in Windows Security.",
                source="Get-MpComputerStatus", available=True, privilege="standard"))
        return checks

    def check_defender_exclusions(self) -> AuditCheck:
        if not powershell.command_exists("Get-MpPreference"):
            return AuditCheck(
                check_id="defender_exclusions", name="Defender exclusions",
                status="unavailable", severity=Severity.MEDIUM,
                explanation="Defender preferences could not be queried.",
                evidence=["Get-MpPreference unavailable"], source="Get-MpPreference",
                available=False)
        exclusions = self.defender.get_exclusions()
        total = sum(len(v) for v in exclusions.values())
        if total == 0:
            return AuditCheck(
                check_id="defender_exclusions", name="Defender exclusions",
                status="secure", severity=Severity.MEDIUM,
                explanation="No Defender path, extension or process exclusions are configured.",
                evidence=["Paths: 0", "Extensions: 0", "Processes: 0"],
                recommendation="Review exclusions periodically if any are added.",
                source="Get-MpPreference", available=True)
        evidence = [f"{label.title()}: {value}" for label, values in exclusions.items()
                    for value in values[:20]]
        return AuditCheck(
            check_id="defender_exclusions", name="Defender exclusions",
            status="warning", severity=Severity.MEDIUM,
            explanation=(f"{total} Defender exclusion(s) are configured. Exclusions can be "
                         "legitimate but also reduce protection."),
            evidence=evidence, recommendation="Review each exclusion and remove unexpected ones "
                                              "manually in Windows Security.",
            source="Get-MpPreference", available=True)

    def check_firewall(self) -> AuditCheck:
        result = powershell.run(
            "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,"
            "DefaultOutboundAction", timeout=45, json_output=True)
        data = result.json() if result.ok else None
        profiles = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        if profiles:
            disabled = [p.get("Name") for p in profiles if not p.get("Enabled")]
            evidence = [f"{p.get('Name')}: enabled={p.get('Enabled')}, "
                        f"inbound={p.get('DefaultInboundAction')}, "
                        f"outbound={p.get('DefaultOutboundAction')}" for p in profiles]
            return AuditCheck(
                check_id="firewall", name="Windows Firewall",
                status="secure" if not disabled else "critical",
                severity=Severity.CRITICAL,
                explanation=("All firewall profiles are enabled." if not disabled else
                             f"Disabled firewall profile(s): {', '.join(map(str, disabled))}."),
                evidence=evidence,
                recommendation="Enable every firewall profile in Windows Security.",
                source="Get-NetFirewallProfile", available=True)
        # Fallback: netsh text parsing.
        netsh = powershell.run("netsh advfirewall show allprofiles state", timeout=30)
        if netsh.ok and netsh.stdout:
            states = re.findall(r"(?im)^\s*(Domain|Private|Public) Profile Settings:.*?"
                                r"State\s+(ON|OFF)", netsh.stdout, re.S)
            if states:
                disabled = [name for name, state in states if state.upper() != "ON"]
                return AuditCheck(
                    check_id="firewall", name="Windows Firewall",
                    status="secure" if not disabled else "critical",
                    severity=Severity.CRITICAL,
                    explanation=("All firewall profiles are enabled." if not disabled else
                                 f"Disabled profile(s): {', '.join(disabled)}."),
                    evidence=[f"{n}: {s}" for n, s in states],
                    recommendation="Enable every firewall profile in Windows Security.",
                    source="netsh advfirewall", available=True)
        return AuditCheck(
            check_id="firewall", name="Windows Firewall", status="unavailable",
            severity=Severity.HIGH,
            explanation="Firewall status could not be read.",
            evidence=[netsh.stderr or result.stderr or "No response"],
            recommendation="Check Windows Security manually.",
            source="Get-NetFirewallProfile / netsh", available=False)

    def check_uac(self) -> AuditCheck:
        if not winreg or os.name != "nt":
            return AuditCheck(check_id="uac", name="User Account Control", status="unavailable",
                              severity=Severity.HIGH, explanation="Registry unavailable.",
                              available=False)
        values: dict[str, Any] = {}
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                                 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
            try:
                for name in ("EnableLUA", "ConsentPromptBehaviorAdmin",
                             "PromptOnSecureDesktop", "FilterAdministratorToken"):
                    try:
                        values[name], _ = winreg.QueryValueEx(key, name)
                    except OSError:
                        values[name] = None
            finally:
                winreg.CloseKey(key)
        except OSError as exc:
            return AuditCheck(check_id="uac", name="User Account Control",
                              status="unavailable", severity=Severity.HIGH,
                              explanation=f"Could not read UAC policy: {exc}",
                              evidence=[str(exc)], available=False)
        enabled = values.get("EnableLUA")
        prompt = values.get("ConsentPromptBehaviorAdmin")
        status = "secure"
        explanation = "UAC is enabled."
        if enabled == 0:
            status, explanation = "critical", "UAC (EnableLUA) is disabled."
        elif prompt == 0:
            status, explanation = "warning", "UAC is enabled but administrators are prompted " \
                                             "without secure desktop elevation consent."
        return AuditCheck(
            check_id="uac", name="User Account Control", status=status,
            severity=Severity.HIGH, explanation=explanation,
            evidence=[f"{k}: {v}" for k, v in values.items()],
            recommendation="Keep UAC enabled and use the default elevation prompt.",
            source="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            available=True)

    def check_secure_boot(self) -> AuditCheck:
        result = powershell.run(
            "try { $v = Confirm-SecureBootUEFI; [pscustomobject]@{Supported=$true;Enabled=$v} }"
            " catch { [pscustomobject]@{Supported=$false;Enabled=$null;"
            "Error=$_.Exception.Message} }", timeout=30, json_output=True)
        data = result.json()
        if not isinstance(data, dict):
            return AuditCheck(check_id="secure_boot", name="Secure Boot", status="unknown",
                              severity=Severity.MEDIUM,
                              explanation="Secure Boot state could not be determined.",
                              evidence=[result.stderr or result.error or "No response"],
                              recommendation="Check firmware settings if this is a UEFI system.",
                              source="Confirm-SecureBootUEFI", available=False)
        if not data.get("Supported"):
            return AuditCheck(
                check_id="secure_boot", name="Secure Boot", status="unavailable",
                severity=Severity.MEDIUM,
                explanation="Secure Boot is not supported or the system uses legacy BIOS.",
                evidence=[str(data.get("Error") or "Not supported")],
                recommendation="Use UEFI with Secure Boot where the hardware supports it.",
                source="Confirm-SecureBootUEFI", available=False)
        enabled = bool(data.get("Enabled"))
        return AuditCheck(
            check_id="secure_boot", name="Secure Boot",
            status="secure" if enabled else "warning", severity=Severity.MEDIUM,
            explanation=("Secure Boot is enabled." if enabled else "Secure Boot is disabled."),
            evidence=[f"Enabled: {enabled}"],
            recommendation="Enable Secure Boot in firmware if compatible with your setup.",
            source="Confirm-SecureBootUEFI", available=True)

    def check_tpm(self) -> AuditCheck:
        result = powershell.run(
            "if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) {"
            " try { Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled,"
            "TpmActivated,ManufacturerIdTxt } catch { '{}' }"
            "} else { '{}' }", timeout=45, json_output=True)
        data = result.json()
        if not isinstance(data, dict) or not data:
            return AuditCheck(
                check_id="tpm", name="Trusted Platform Module", status="unavailable",
                severity=Severity.MEDIUM,
                explanation="TPM status could not be read. This often requires administrator "
                            "rights or the cmdlet is not present.",
                evidence=[result.stderr or result.error or "No TPM data"],
                recommendation="Check TPM status in Windows Security > Device security.",
                source="Get-Tpm", available=False, privilege="administrator")
        present = data.get("TpmPresent")
        ready = data.get("TpmReady")
        if present is False:
            return AuditCheck(check_id="tpm", name="Trusted Platform Module", status="warning",
                              severity=Severity.MEDIUM,
                              explanation="No TPM is present or enabled.",
                              evidence=[f"TpmPresent: {present}"],
                              recommendation="Enable the firmware TPM (fTPM/PTT) if available.",
                              source="Get-Tpm", available=True)
        return AuditCheck(
            check_id="tpm", name="Trusted Platform Module",
            status="secure" if ready else "warning", severity=Severity.MEDIUM,
            explanation=("TPM is present and ready." if ready else
                         "TPM is present but not ready."),
            evidence=[f"{k}: {v}" for k, v in data.items()],
            recommendation="Check TPM status if device encryption is required.",
            source="Get-Tpm", available=True)

    def check_updates(self) -> AuditCheck:
        result = powershell.run(
            "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 "
            "HotFixID,InstalledOn,Description", timeout=60, json_output=True)
        data = result.json()
        if isinstance(data, list):
            data = data[0] if data else None
        if not isinstance(data, dict) or not data.get("HotFixID"):
            return AuditCheck(
                check_id="windows_updates", name="Windows updates", status="unknown",
                severity=Severity.MEDIUM,
                explanation="Installed update history could not be read.",
                evidence=[result.stderr or result.error or "No update data"],
                recommendation="Check Windows Update manually.",
                source="Get-HotFix", available=False)
        installed_raw = str(data.get("InstalledOn") or "")
        age = _parse_age_days(installed_raw)
        status = "unknown"
        explanation = "Latest installed update date could not be determined."
        if age is not None:
            status = "secure" if age <= 45 else "warning" if age <= 90 else "critical"
            explanation = f"Most recent installed update is approximately {age:.0f} days old."
        return AuditCheck(
            check_id="windows_updates", name="Windows updates", status=status,
            severity=Severity.MEDIUM, explanation=explanation,
            evidence=[f"Latest update: {data.get('HotFixID')}",
                      f"Installed: {installed_raw}", f"Age (days): {age}"],
            recommendation="Install pending Windows updates after testing.",
            source="Get-HotFix (may not include every update channel)",
            available=age is not None)

    def check_disk_encryption(self) -> AuditCheck:
        result = powershell.run(
            "if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {"
            " try { Get-BitLockerVolume -MountPoint $env:SystemDrive | "
            "Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage"
            " } catch { '{}' } } else { '{}' }", timeout=45, json_output=True)
        data = result.json()
        if isinstance(data, list):
            data = data[0] if data else None
        if isinstance(data, dict) and data.get("ProtectionStatus") is not None:
            protection = str(data.get("ProtectionStatus"))
            status_value = str(data.get("VolumeStatus") or "")
            if protection.lower() == "on":
                status, explanation = "secure", "BitLocker protection is on for the system drive."
            elif status_value.lower() == "fullydecrypted":
                status, explanation = "warning", "The system drive is not encrypted with BitLocker."
            else:
                status = "warning"
                explanation = (f"BitLocker is present but protection is {protection}; "
                               f"volume state: {status_value}.")
            return AuditCheck(
                check_id="disk_encryption", name="Disk encryption", status=status,
                severity=Severity.MEDIUM, explanation=explanation,
                evidence=[f"{k}: {v}" for k, v in data.items()],
                recommendation="Enable BitLocker or device encryption where supported.",
                source="Get-BitLockerVolume", available=True)
        # manage-bde fallback works without the module sometimes.
        bde = powershell.run("manage-bde -status $env:SystemDrive", timeout=45)
        if bde.ok:
            status_match = re.search(r"(?im)^\s*Protection Status:\s*(.+)$", bde.stdout)
            pct_match = re.search(r"(?im)^\s*Percentage Encrypted:\s*(.+)$", bde.stdout)
            if status_match:
                protection = status_match.group(1).strip()
                encrypted = pct_match.group(1).strip() if pct_match else ""
                on = "protection on" in protection.lower()
                return AuditCheck(
                    check_id="disk_encryption", name="Disk encryption",
                    status="secure" if on else "warning", severity=Severity.MEDIUM,
                    explanation=("BitLocker protection is on." if on else
                                 f"BitLocker protection state: {protection}."),
                    evidence=[f"Protection: {protection}", f"Encrypted: {encrypted}"],
                    recommendation="Enable device encryption where supported.",
                    source="manage-bde", available=True)
        return AuditCheck(
            check_id="disk_encryption", name="Disk encryption", status="unavailable",
            severity=Severity.MEDIUM,
            explanation="Encryption status could not be read. BitLocker cmdlets may require "
                        "administrator rights or the feature may be unavailable.",
            evidence=[(bde.stderr or result.stderr or "No response")[:500]],
            recommendation="Check BitLocker status in Control Panel if required.",
            source="Get-BitLockerVolume / manage-bde", available=False,
            privilege="administrator")

    def check_third_party_av(self) -> AuditCheck:
        result = powershell.run(
            "try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct "
            "| Select-Object displayName,productState,pathToSignedProductExe } catch { '[]' }",
            timeout=45, json_output=True)
        data = result.json()
        products = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        if not products:
            return AuditCheck(
                check_id="third_party_av", name="Registered antivirus products",
                status="unavailable", severity=Severity.LOW,
                explanation="No registered antivirus products were reported. Defender may be "
                            "the only provider and is checked separately.",
                evidence=[result.stderr or result.error or "No products"],
                recommendation="Confirm protection status in Windows Security.",
                source="SecurityCenter2", available=False)
        return AuditCheck(
            check_id="third_party_av", name="Registered antivirus products",
            status="secure", severity=Severity.LOW,
            explanation=f"{len(products)} antivirus product(s) registered with Windows Security.",
            evidence=[f"{p.get('displayName')} (state {p.get('productState')})"
                      for p in products if isinstance(p, dict)],
            recommendation="Ensure one real-time antivirus engine remains active.",
            source="SecurityCenter2", available=True)


def _parse_age_days(value: str) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("/Date("):
        try:
            ms = int(text[6:].split("+")[0].split("-")[0].rstrip(")/"))
            return max(0.0, (time.time() - ms / 1000) / 86400)
        except ValueError:
            return None
    for fmt in ("%m/%d/%Y", "%Y-%m-%d", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds() / 86400)
        except ValueError:
            continue
    return None
