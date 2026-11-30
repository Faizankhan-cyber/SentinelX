"""Deterministic threat detection engine for normalized cloud security telemetry."""

import re
from datetime import datetime, timezone
from typing import Any

# Rule metadata: (technique_id, technique_name, tactic, severity, title_prefix, recommendation)
MITRE_CATALOG: dict[str, tuple[str, str, str, str, str, str]] = {
    "brute_force": (
        "T1110",
        "Brute Force",
        "Credential Access",
        "critical",
        "Brute Force",
        "Block offending source IPs at Conditional Access and perimeter firewall, revoke active sessions, initiate a forced password reset, and verify phishing-resistant MFA.",
    ),
    "suspicious_login": (
        "T1078",
        "Valid Accounts",
        "Initial Access",
        "high",
        "Suspicious Login",
        "Revoke all Entra ID refresh tokens for the user, confirm sign-in legitimacy out-of-band, require compliant device enforcement, and review sign-in risk policies.",
    ),
    "privilege_escalation": (
        "T1098",
        "Account Manipulation",
        "Privilege Escalation",
        "critical",
        "Privilege Escalation",
        "Revert unauthorized role assignments immediately, rotate credentials or service principal secrets, enforce Privileged Identity Management (PIM) JIT access, and audit recent control-plane activity.",
    ),
    "abnormal_activity": (
        "T1078.004",
        "Cloud Accounts",
        "Defense Evasion",
        "medium",
        "Abnormal Activity",
        "Correlate multi-IP telemetry for impossible travel or token replay, terminate unverified sessions, and apply IP reputation and named-location restrictions.",
    ),
    "data_exfiltration": (
        "T1530",
        "Data from Cloud Storage",
        "Collection",
        "high",
        "Data Exfiltration Indicators",
        "Revoke exposed SAS tokens and storage access keys, terminate active mailbox/storage sessions, audit accessed data objects, and enable private endpoint and DLP controls.",
    ),
    "persistence": (
        "T1556",
        "Modify Authentication Process",
        "Persistence",
        "high",
        "Persistence Policy Change",
        "Restore baseline Conditional Access and authentication policies immediately, remove unauthorized exclusions, and audit identity administrator activity logs.",
    ),
}

TRUSTED_LOCATIONS = {
    "new york, us",
    "san francisco, us",
    "seattle, us",
    "chicago, us",
    "austin, us",
    "azure east us",
    "azure west us",
    "east us",
    "west us",
}

PRIVILEGE_KEYWORDS = (
    "role assigned",
    "role assignment",
    "permission granted",
    "admin consent",
    "privilege escalation",
    "add member to role",
    "global administrator",
    "privileged role",
    "owner role",
)

DATA_ACCESS_KEYWORDS = (
    "storage",
    "blob",
    "download",
    "export",
    "key vault",
    "secret",
    "mailbox",
    "sharepoint",
    "exfiltrat",
    "bulk",
    "sas token",
)

PERSISTENCE_KEYWORDS = (
    "conditional access",
    "authentication policy",
    "mfa policy",
    "trusted location",
    "federation",
    "authentication method",
    "auth method",
    "authentication process",
)


def _slugify_user(user: str) -> str:
    """Convert a user principal into a deterministic URL-safe slug."""
    slug = re.sub(r"[^a-z0-9]+", "-", user.lower()).strip("-")
    return slug or "unknown"


def _short_user(user: str) -> str:
    """Return the local username part of an email/UPN for concise incident titles."""
    return user.split("@", 1)[0] if "@" in user else user


def _normalize_event(event: Any) -> dict[str, Any]:
    """Normalize dict or ORM SecurityEvent objects into a uniform dictionary."""
    if isinstance(event, dict):
        getter = event.get
    else:
        getter = lambda key, default=None: getattr(event, key, default)

    user = str(getter("user_principal") or getter("user") or "unknown")
    source_ip = str(getter("source_ip") or getter("ip") or "")
    raw_risk = getter("risk_score")
    if raw_risk is None:
        raw_risk = getter("risk", 0)
    risk = int(raw_risk or 0)
    raw_data = getter("raw_data")
    if not isinstance(raw_data, dict):
        raw_data = {}

    return {
        "id": getter("id"),
        "timestamp": getter("timestamp") or getter("time"),
        "user": user,
        "ip": source_ip,
        "location": str(getter("location") or ""),
        "action": str(getter("action") or ""),
        "outcome": str(getter("outcome") or ""),
        "risk": risk,
        "source": str(getter("source") or ""),
        "device": str(getter("device") or ""),
        "raw_data": raw_data,
    }


def _is_unusual_location(location: str, raw_data: dict[str, Any]) -> bool:
    """Determine whether an event location appears outside trusted corporate regions."""
    if raw_data.get("unusual_location") is True:
        return True
    normalized = location.strip().lower()
    if not normalized or normalized == "unknown":
        return True
    return normalized not in TRUSTED_LOCATIONS


def _build_alert(
    kind: str,
    user: str,
    summary: str,
    matched_events: list[dict[str, Any]],
    now_iso: str,
) -> dict[str, Any]:
    """Construct a standardized incident detection payload from rule metadata."""
    technique, technique_name, tactic, severity, title_prefix, recommendation = MITRE_CATALOG[kind]
    event_ids = [str(e["id"]) for e in matched_events if e.get("id")]
    kind_slug = kind.replace("_", "-")
    return {
        "id": f"inc-{kind_slug}-{_slugify_user(user)}",
        "kind": kind,
        "title": f"{title_prefix} · {_short_user(user)}",
        "severity": severity,
        "user": user,
        "technique": technique,
        "technique_name": technique_name,
        "tactic": tactic,
        "summary": summary,
        "event_count": len(matched_events),
        "event_ids": event_ids,
        "recommendation": recommendation,
        "status": "open",
        "created_at": now_iso,
    }


def detect(events: list[Any]) -> list[dict[str, Any]]:
    """Run all deterministic detection rules across normalized cloud security events."""
    by_user: dict[str, list[dict[str, Any]]] = {}
    for raw_event in events:
        normalized = _normalize_event(raw_event)
        by_user.setdefault(normalized["user"], []).append(normalized)

    now_iso = datetime.now(timezone.utc).isoformat()
    alerts: list[dict[str, Any]] = []

    for user, rows in by_user.items():
        # 1. Brute Force (T1110): 5+ authentication failures for the same user
        failures = [r for r in rows if r["outcome"].lower() == "failure"]
        if len(failures) >= 5:
            ips = sorted({r["ip"] for r in failures if r["ip"]})
            ip_note = f" from {', '.join(ips[:3])}" if ips else ""
            alerts.append(
                _build_alert(
                    "brute_force",
                    user,
                    f"{len(failures)} failed authentication attempts targeting {user}{ip_note} indicate an active brute-force attack.",
                    failures,
                    now_iso,
                )
            )

        # 2. Suspicious Login (T1078): high-risk score from unusual location/device (non-failure)
        suspicious_logins = [
            r
            for r in rows
            if r["risk"] >= 75
            and r["outcome"].lower() != "failure"
            and (
                not r["action"].strip()
                or any(kw in r["action"].lower() for kw in ("sign-in", "signin", "login", "logon", "auth", "mfa"))
            )
            and (
                _is_unusual_location(r["location"], r["raw_data"])
                or "unmanaged" in r["device"].lower()
                or "unknown" in r["device"].lower()
            )
            and not any(kw in r["action"].lower() for kw in PRIVILEGE_KEYWORDS + PERSISTENCE_KEYWORDS)
        ]
        if suspicious_logins:
            locations = sorted({r["location"] or "Unknown" for r in suspicious_logins})
            peak_risk = max(r["risk"] for r in suspicious_logins)
            alerts.append(
                _build_alert(
                    "suspicious_login",
                    user,
                    f"High-risk sign-in activity (peak risk score {peak_risk}) observed for {user} from unusual location(s): {', '.join(locations)}.",
                    suspicious_logins,
                    now_iso,
                )
            )

        # 3. Privilege Escalation (T1098): directory role assignment or permission grant
        priv_events = [
            r
            for r in rows
            if r["outcome"].lower() != "failure"
            and any(kw in r["action"].lower() for kw in PRIVILEGE_KEYWORDS)
        ]
        if priv_events:
            actions = sorted({r["action"] for r in priv_events})
            alerts.append(
                _build_alert(
                    "privilege_escalation",
                    user,
                    f"{len(priv_events)} privileged role/permission change(s) detected for {user}: {'; '.join(actions[:2])}.",
                    priv_events,
                    now_iso,
                )
            )

        # 4. Abnormal Activity (T1078.004): same user observed across 3+ distinct IP addresses
        distinct_ips = sorted({r["ip"] for r in rows if r["ip"]})
        if len(rows) >= 3 and len(distinct_ips) >= 3:
            alerts.append(
                _build_alert(
                    "abnormal_activity",
                    user,
                    f"{user} accessed cloud resources across {len(distinct_ips)} distinct IP addresses ({', '.join(distinct_ips[:4])}) within the monitoring window.",
                    rows,
                    now_iso,
                )
            )

        # 5. Data Exfiltration Indicators (T1530): unusual cloud data/vault/mailbox access
        data_events = [
            r
            for r in rows
            if r["outcome"].lower() != "failure"
            and any(kw in r["action"].lower() for kw in DATA_ACCESS_KEYWORDS)
        ]
        anomalous_data = [
            r
            for r in data_events
            if r["risk"] >= 65
            or any(k in r["action"].lower() for k in ("bulk", "export", "exfiltrat"))
            or int(r["raw_data"].get("bytes_transferred", 0) or 0) >= 100_000_000
            or bool(r["raw_data"].get("unusual_access") or r["raw_data"].get("anomaly"))
            or (r["location"] and _is_unusual_location(r["location"], r["raw_data"]))
        ]
        if anomalous_data or len(data_events) >= 5:
            matched_data = anomalous_data if anomalous_data else data_events
            sources = sorted({r["source"] for r in matched_data if r["source"]})
            alerts.append(
                _build_alert(
                    "data_exfiltration",
                    user,
                    f"Unusual cloud data access indicators for {user} across {', '.join(sources) or 'cloud storage'} ({len(matched_data)} anomalous access event(s)).",
                    matched_data,
                    now_iso,
                )
            )

        # 6. Persistence (T1556): conditional access or authentication policy changes
        persistence_events = [
            r
            for r in rows
            if r["outcome"].lower() != "failure"
            and any(kw in r["action"].lower() for kw in PERSISTENCE_KEYWORDS)
        ]
        if persistence_events:
            actions = sorted({r["action"] for r in persistence_events})
            alerts.append(
                _build_alert(
                    "persistence",
                    user,
                    f"Authentication or Conditional Access policy modification detected for {user}: {'; '.join(actions[:2])}.",
                    persistence_events,
                    now_iso,
                )
            )

    return alerts
