"""

Dynamic risk scoring from endpoint posture + file integrity signals.

Weights are documented here for audit and tuning.

"""

from __future__ import annotations



import json

import os

from pathlib import Path

from typing import Any

from fim_policy import default_policy_dict

# Score weights (sum capped at 100)

WEIGHT_FIREWALL_DISABLED = 30

WEIGHT_DEFENDER_REALTIME_OFF = 30

WEIGHT_BITLOCKER_OFF = 20

WEIGHT_WINDOWS_UPDATE_STALE = 20

# FIM: base spike + small increment per extra event (tampering indicator)

WEIGHT_FIM_BASE = 40

WEIGHT_FIM_PER_EXTRA = 2

WEIGHT_FIM_EXTRA_CAP = 20

# Small bump when only low-noise / info-tier file events exist

WEIGHT_FIM_INFO_CAP = 12





HIGH_SEVERITY_EXTS = frozenset(

    {".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".msi", ".scr", ".com", ".vbs", ".js", ".jar"}

)

MEDIUM_SEVERITY_EXTS = frozenset({".config", ".xml", ".ini", ".reg", ".yaml", ".yml", ".json", ".conf", ".cnf"})

INFO_SEVERITY_EXTS = frozenset({".txt", ".md", ".rst", ".csv", ".html", ".htm"})





def _normalize_ext_list(ignore_extensions: list[str]) -> set[str]:

    out: set[str] = set()

    for e in ignore_extensions or []:

        s = str(e).strip().lower()

        if not s:

            continue

        if not s.startswith("."):

            s = "." + s

        out.add(s)

    return out





def path_matches_ignore(path: str, ignore_exts: set[str]) -> bool:

    """True if path ends with an ignored extension (e.g. .tmp, .log)."""

    if not path or not ignore_exts:

        return False

    pl = path.replace("\\", "/").lower()

    for ext in ignore_exts:

        if ext and (pl.endswith(ext) or pl.endswith(ext + "/")):

            return True

    base = os.path.basename(pl)

    if base.endswith("~") or base.startswith("~$"):

        return True

    return False





def classify_fim_path_severity(path: str) -> str:

    """Return info | medium | high for a relative or absolute file path."""

    if not path:

        return "info"

    p = path.replace("\\", "/").lower()

    base = os.path.basename(p)

    ext = Path(base).suffix.lower()



    if ext in HIGH_SEVERITY_EXTS:

        return "high"

    if base == ".env" or base.endswith(".env") or "/.env" in p or p.endswith(".pem") or p.endswith(".key"):

        return "high"

    if "id_rsa" in base or "credentials" in p or "secrets" in p or "shadow" == base:

        return "high"



    if ext in MEDIUM_SEVERITY_EXTS:

        return "medium"



    if ext in INFO_SEVERITY_EXTS:

        return "info"



    return "info"





def enrich_fim_event(ev: dict[str, Any], ignore_exts: set[str]) -> dict[str, Any]:

    path = str(ev.get("path", "?"))

    evt = str(ev.get("event", "change")).lower()

    ignored = path_matches_ignore(path, ignore_exts)

    if evt == "indexed":
        return {
            "path": ev.get("path", "?"),
            "event": "indexed",
            "sha256": ev.get("sha256"),
            "severity": "info",
            "noise": ignored,
        }

    base_sev = classify_fim_path_severity(path)

    severity = base_sev

    if evt == "deleted":

        if base_sev == "high":

            severity = "high"

        elif base_sev == "medium":

            severity = "high"

        else:

            severity = "medium"

    out = {

        "path": ev.get("path", "?"),

        "event": ev.get("event", "change"),

        "sha256": ev.get("sha256"),

        "severity": severity,

        "noise": ignored,

    }

    if ev.get("dest_path") is not None:

        out["dest_path"] = ev["dest_path"]

    return out





def _normalize_fim_events(raw: list[Any]) -> list[dict[str, Any]]:

    out: list[dict[str, Any]] = []

    for item in raw or []:

        if isinstance(item, dict):

            out.append(

                {

                    "path": item.get("path", item.get("display", "?")),

                    "event": item.get("event", "change"),

                    "sha256": item.get("sha256"),

                    "dest_path": item.get("dest_path"),

                }

            )

        else:

            out.append({"path": str(item), "event": "unknown", "sha256": None})

    return out





def compute_risk(

    payload: dict,

    fim_policy: dict | None = None,

) -> tuple[int, list[dict[str, str]], list[str]]:

    """

    Returns: (score 0-100, structured alerts, flat recommended-action strings).

    """

    policy = fim_policy or default_policy_dict()

    ignore_exts = _normalize_ext_list(policy.get("ignore_extensions") or [])



    score = 0

    alerts: list[dict[str, str]] = []



    fw = payload.get("firewall") or {}

    if fw.get("enabled_all_profiles") is False:

        score += WEIGHT_FIREWALL_DISABLED

        alerts.append(

            {

                "severity": "high",

                "category": "firewall",

                "message": "One or more Windows Firewall profiles are disabled.",

                "recommended_action": "Enable Windows Firewall on Domain, Private, and Public profiles.",

            }

        )

    elif fw.get("enabled_all_profiles") is None:

        alerts.append(

            {

                "severity": "low",

                "category": "firewall",

                "message": "Firewall status could not be determined on this endpoint.",

                "recommended_action": "Verify firewall policy via GPO or Intune and ensure telemetry runs with sufficient privileges.",

            }

        )



    defender = payload.get("defender") or {}

    if defender.get("realtime_enabled") is False:

        score += WEIGHT_DEFENDER_REALTIME_OFF

        alerts.append(

            {

                "severity": "high",

                "category": "defender",

                "message": "Microsoft Defender real-time protection appears disabled.",

                "recommended_action": "Turn on real-time protection and clear conflicting security products.",

            }

        )

    elif defender.get("realtime_enabled") is None:

        alerts.append(

            {

                "severity": "low",

                "category": "defender",

                "message": "Defender status could not be determined.",

                "recommended_action": "Run the agent with permissions to read Defender status or validate via MDM.",

            }

        )



    bl = payload.get("bitlocker") or {}

    if bl.get("system_drive_protected") is False:

        score += WEIGHT_BITLOCKER_OFF

        alerts.append(

            {

                "severity": "medium",

                "category": "bitlocker",

                "message": "System volume is not BitLocker-protected.",

                "recommended_action": "Enable BitLocker on the OS drive and store recovery keys securely.",

            }

        )



    wu = payload.get("windows_update") or {}

    days = wu.get("last_update_days_ago")

    if days is not None and days > 30:

        score += WEIGHT_WINDOWS_UPDATE_STALE

        alerts.append(

            {

                "severity": "medium",

                "category": "windows_update",

                "message": f"No successful update recorded in {days} days (threshold 30).",

                "recommended_action": "Install cumulative updates and verify Windows Update is not blocked.",

            }

        )



    raw_events = _normalize_fim_events(payload.get("document_changes") or [])

    enriched = [enrich_fim_event(e, ignore_exts) for e in raw_events]

    scoring_pool = [
        e
        for e in enriched
        if not e.get("noise") and str(e.get("event", "")).lower() != "indexed"
    ]



    significant = [e for e in scoring_pool if e.get("severity") in ("high", "medium")]

    if significant:

        extra = min(WEIGHT_FIM_EXTRA_CAP, WEIGHT_FIM_PER_EXTRA * max(0, len(significant) - 1))

        score += WEIGHT_FIM_BASE + extra

        high_n = sum(1 for e in significant if e.get("severity") == "high")

        msg = f"{len(significant)} significant file event(s)"

        if high_n:

            msg += f" ({high_n} high-severity)"

        msg += " in the reporting window."

        alerts.append(

            {

                "severity": "high",

                "category": "file_integrity",

                "message": msg,

                "recommended_action": "Review listed paths, verify authorized change management, and investigate unauthorized access.",

            }

        )

    elif scoring_pool:

        info_extra = min(WEIGHT_FIM_INFO_CAP, 4 + 2 * max(0, len(scoring_pool) - 1))

        score += info_extra

        alerts.append(

            {

                "severity": "low",

                "category": "file_integrity",

                "message": f"{len(scoring_pool)} low-severity file event(s) (e.g. documents); confirm they are expected.",

                "recommended_action": "Tune ignored extensions in FIM policy if noise persists; investigate unexpected paths.",

            }

        )



    score = min(score, 100)

    flat = [a["recommended_action"] for a in alerts]

    return score, alerts, flat





def fim_events_for_storage(payload: dict, fim_policy: dict | None = None) -> str:

    policy = fim_policy or default_policy_dict()

    ignore_exts = _normalize_ext_list(policy.get("ignore_extensions") or [])

    raw_events = _normalize_fim_events(payload.get("document_changes") or [])

    enriched = [enrich_fim_event(e, ignore_exts) for e in raw_events]

    return json.dumps(enriched)





def list_critical_fim_for_alerts(

    payload: dict,

    fim_policy: dict | None = None,

) -> list[dict[str, Any]]:

    """Events that should trigger immediate notifications (high severity or sensitive delete)."""

    policy = fim_policy or default_policy_dict()

    ignore_exts = _normalize_ext_list(policy.get("ignore_extensions") or [])

    raw_events = _normalize_fim_events(payload.get("document_changes") or [])

    out: list[dict[str, Any]] = []

    for e in raw_events:

        enriched = enrich_fim_event(e, ignore_exts)

        if enriched.get("noise"):

            continue

        if str(enriched.get("event", "")).lower() == "indexed":

            continue

        if enriched.get("severity") == "high":

            out.append(enriched)

        elif enriched.get("event") == "deleted" and enriched.get("severity") == "medium":

            out.append(enriched)

    return out
