"""
Collect real Windows security posture via PowerShell (no extra Python deps).
Returns None for unknown values when queries fail or require unavailable privileges.
"""
from __future__ import annotations

import json
import subprocess
from typing import Any


def _powershell_json(expr: str, timeout: float = 20.0) -> Any:
    """Run a PowerShell expression that outputs JSON (primitive or object)."""
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", expr],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    out = (completed.stdout or "").strip()
    if not out or out.lower() in ("null", "$null", "none"):
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return None


def get_machine_guid() -> str | None:
    """Stable per-install Windows machine identifier."""
    v = _powershell_json(
        "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' "
        "-Name MachineGuid -ErrorAction Stop).MachineGuid | ConvertTo-Json -Compress"
    )
    if isinstance(v, str) and v.strip():
        return v.strip()
    return None


def _firewall() -> dict[str, Any]:
    expr = r"""
$ErrorActionPreference = 'Stop'
try {
  $profiles = @(Get-NetFirewallProfile)
  if ($profiles.Count -eq 0) { 'null' ; exit }
  $enabled = ($profiles | Where-Object { $_.Enabled -eq $true }).Count -eq $profiles.Count
  $enabled | ConvertTo-Json -Compress
} catch {
  'null'
}
""".strip()
    raw = _powershell_json(expr)
    if raw is None:
        return {"enabled_all_profiles": None}
    return {"enabled_all_profiles": bool(raw)}


def _defender() -> dict[str, Any]:
    status = get_defender_security_status()
    return {"realtime_enabled": status.get("realtime_enabled")}


def get_defender_security_status() -> dict[str, Any]:
    """
    WinDefend service state plus Defender real-time protection (Security Center).
    defender_off is True when the service is stopped or RT protection is disabled.
    """
    expr = r"""
$ErrorActionPreference = 'SilentlyContinue'
$svc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
$svcRunning = ($null -ne $svc) -and ($svc.Status -eq 'Running')
$rt = $null
try {
  $p = Get-MpPreference -ErrorAction Stop
  $rt = -not [bool]$p.DisableRealtimeMonitoring
} catch {}
@{
  windefend_running = $svcRunning
  realtime_enabled = $rt
} | ConvertTo-Json -Compress
""".strip()
    raw = _powershell_json(expr, timeout=15.0)
    if not isinstance(raw, dict):
        return {
            "windefend_running": None,
            "realtime_enabled": None,
            "defender_off": False,
        }
    svc_running = raw.get("windefend_running")
    rt = raw.get("realtime_enabled")
    defender_off = False
    if svc_running is False:
        defender_off = True
    elif rt is False:
        defender_off = True
    return {
        "windefend_running": svc_running if svc_running is not None else None,
        "realtime_enabled": rt if rt is not None else None,
        "defender_off": defender_off,
    }


def _bitlocker() -> dict[str, Any]:
    expr = r"""
$ErrorActionPreference = 'SilentlyContinue'
if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) { 'null'; exit }
try {
  $mount = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
  $v = Get-BitLockerVolume -MountPoint $mount -ErrorAction Stop
  $ok = ($v.ProtectionStatus -eq 'On') -or ($v.ProtectionStatus -eq 1)
  $ok | ConvertTo-Json -Compress
} catch {
  'null'
}
""".strip()
    raw = _powershell_json(expr, timeout=5.0)
    if raw is None:
        return {"system_drive_protected": None}
    return {"system_drive_protected": bool(raw)}


def _windows_update_days() -> dict[str, Any]:
    expr = r"""
$ErrorActionPreference = 'SilentlyContinue'
try {
  $h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object { [datetime]$_.InstalledOn } -Descending | Select-Object -First 1
  if ($null -eq $h) { 'null' ; exit }
  $days = [int]([datetime]::UtcNow.Date - [datetime]$h.InstalledOn.Date).TotalDays
  $days | ConvertTo-Json -Compress
} catch {
  'null'
}
""".strip()
    raw = _powershell_json(expr)
    if raw is None:
        return {"last_update_days_ago": None}
    try:
        return {"last_update_days_ago": int(raw)}
    except (TypeError, ValueError):
        return {"last_update_days_ago": None}


def get_system_status() -> dict[str, Any]:
    """Merge telemetry dicts for the ingest payload."""
    sections: list[tuple[str, Any]] = [
        ("firewall", _firewall),
        ("defender", _defender),
        ("bitlocker", _bitlocker),
        ("windows_update", _windows_update_days),
    ]
    out: dict[str, Any] = {}
    for key, fn in sections:
        try:
            out[key] = fn()
        except Exception:
            out[key] = {}
    return out


def get_recent_security_events(limit: int = 8) -> list[dict[str, Any]]:
    """Best-effort pull of recent Windows Security log entries."""
    expr = rf"""
$ErrorActionPreference = 'SilentlyContinue'
try {{
  $rows = Get-WinEvent -FilterHashtable @{{LogName='Security'}} -MaxEvents {int(limit)} |
    Select-Object TimeCreated,Id,LevelDisplayName,ProviderName,Message
  $rows | ConvertTo-Json -Compress
}} catch {{
  '[]'
}}
""".strip()
    raw = _powershell_json(expr, timeout=25.0)
    if raw is None:
        return []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        msg = str(item.get("Message") or "").replace("\r", " ").replace("\n", " ").strip()
        out.append(
            {
                "event_id": int(item.get("Id") or 0),
                "provider": str(item.get("ProviderName") or ""),
                "level": str(item.get("LevelDisplayName") or "Information"),
                "time_created": item.get("TimeCreated"),
                "message": msg[:400],
            }
        )
    return out
