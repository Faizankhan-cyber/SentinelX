"""Deterministic AI Security Analyst generating structured SOC investigation reports."""

from datetime import datetime
from typing import Any

_TECHNIQUE_TO_KIND = {
    "T1110": "brute_force",
    "T1078": "suspicious_login",
    "T1098": "privilege_escalation",
    "T1078.004": "abnormal_activity",
    "T1530": "data_exfiltration",
    "T1556": "persistence",
}

_KIND_NARRATIVES: dict[str, dict[str, Any]] = {
    "brute_force": {
        "vector": "automated credential-stuffing or password-spraying bursts targeting interactive Entra ID authentication endpoints",
        "risk_rationale": "High-frequency authentication failures from anonymizer or external infrastructure indicate active credential guessing. While failed attempts suggest the primary password has not yet been breached via these requests, sustained bursts increase account lockout risk and frequently precede MFA fatigue or credential-stuffing pivots against adjacent accounts.",
        "mitre_context": "Adversaries leverage Brute Force (T1110) under the Credential Access tactic to systematically guess passwords or replay leaked credential pairs against cloud identity providers when legacy or single-factor endpoints remain reachable.",
        "steps": [
            "Block the offending source IP addresses and autonomous system ranges in Entra ID Conditional Access named locations.",
            "Revoke all active refresh tokens and force re-authentication for the targeted principal.",
            "Initiate an out-of-band identity verification with the account owner and execute a mandatory credential reset.",
            "Audit legacy authentication protocols (IMAP, POP3, SMTP AUTH) and ensure they are blocked tenant-wide.",
            "Verify phishing-resistant FIDO2 or Authenticator number-matching MFA is enforced for the targeted account.",
        ],
    },
    "suspicious_login": {
        "vector": "authenticated access from an atypical geographic location on an unmanaged or untrusted endpoint",
        "risk_rationale": "A successful high-risk sign-in from non-corporate infrastructure carries severe compromise likelihood because valid credentials and potentially session tokens were accepted. Unmanaged endpoints bypass endpoint detection telemetry and device-compliance gates, elevating the probability of immediate post-authentication reconnaissance.",
        "mitre_context": "Valid Accounts (T1078) under Initial Access reflects adversaries authenticating with stolen, phished, or purchased credentials to blend into legitimate cloud identity traffic.",
        "steps": [
            "Immediately revoke all active Entra ID sessions and invalidate OAuth refresh tokens for the affected account.",
            "Place the user account on temporary sign-in hold pending direct out-of-band confirmation with the employee.",
            "Require Hybrid Azure AD Join or Intune device compliance before permitting new session issuance.",
            "Inspect mailbox forwarding rules, newly registered MFA devices, and OAuth app consents created after the sign-in.",
            "Rotate credentials and review Conditional Access risk-based sign-in policies to block high-risk sign-ins automatically.",
        ],
    },
    "privilege_escalation": {
        "vector": "modification of directory role memberships or elevated RBAC permissions outside standard change control",
        "risk_rationale": "Privilege escalation events carry maximum tenant-wide blast radius. Assignment of Global Administrator or equivalent privileged roles enables an actor to disable security controls, create backdoor service principals, export secrets across subscriptions, and conceal audit activity.",
        "mitre_context": "Account Manipulation (T1098) under Privilege Escalation covers adversaries adding roles, permissions, or credentials to maintain or elevate control over cloud resources.",
        "steps": [
            "Verify authorization against approved ITSM change tickets; immediately remove unauthorized role assignments if unapproved.",
            "Rotate all client secrets, certificates, and federated credentials associated with the acting service principal or user.",
            "Transition standing administrative roles to Microsoft Entra Privileged Identity Management (PIM) time-bound eligible assignments.",
            "Review all Azure Activity and Entra ID audit events performed by the elevated principal following the role change.",
            "Enable real-time alerting and mandatory approval workflows for Global Administrator and Privileged Role Administrator activations.",
        ],
    },
    "abnormal_activity": {
        "vector": "distributed access across multiple distinct IP addresses within a compressed operational window",
        "risk_rationale": "Rapid shifts across distinct network origins often signify session token theft, simultaneous adversary proxy routing, or unauthorized credential sharing. Even when individual actions appear routine, multi-origin concurrency weakens attribution and increases lateral-access risk.",
        "mitre_context": "Cloud Accounts (T1078.004) spans Defense Evasion and Initial Access where adversaries reuse valid cloud identities from disparate infrastructure or residential proxies to evade static IP rules.",
        "steps": [
            "Compare session timestamps and ASN owners across all observed source IPs to rule out legitimate VPN or mobile roaming.",
            "Terminate anomalous non-corporate sessions via Microsoft Graph revokeSignInSessions.",
            "Enable Entra ID Identity Protection user-risk and sign-in-risk Conditional Access enforcement.",
            "Enforce token protection (Continuous Access Evaluation) to bind tokens to compliant managed devices.",
            "Review recent API calls and resource reads performed from external IP addresses for unauthorized enumeration.",
        ],
    },
    "data_exfiltration": {
        "vector": "anomalous high-volume cloud storage, Key Vault secret, or Exchange mailbox retrieval from high-risk or external context",
        "risk_rationale": "Bulk retrieval from storage accounts, mailboxes, or secret stores represents direct confidentiality loss and potential regulatory exposure. When combined with high-risk network origin or unmanaged endpoints, unauthorized exfiltration of proprietary data or credentials is highly probable.",
        "mitre_context": "Data from Cloud Storage (T1530) under the Collection tactic captures adversaries accessing cloud object repositories, SAS URLs, or SaaS mail stores to stage or exfiltrate sensitive information.",
        "steps": [
            "Immediately disable compromised user sessions and revoke any recently generated Storage SAS tokens or access keys.",
            "Rotate all secrets, API keys, and certificates stored within accessed Key Vaults.",
            "Inspect Storage Analytics, Microsoft Purview audit logs, and Exchange mailbox audit records to enumerate exact objects accessed.",
            "Restrict Storage Accounts and Key Vaults to private endpoints and approved virtual network service rules.",
            "Engage data-loss-prevention (DLP) and legal/compliance teams to assess potential data exposure scope.",
        ],
    },
    "persistence": {
        "vector": "alteration of Conditional Access policies, MFA exclusions, or authentication enforcement baselines",
        "risk_rationale": "Modifying authentication policies weakens tenant-wide defensive posture rather than just a single account. Adding MFA exclusions or disabling Conditional Access rules creates durable backdoor entry paths that allow future unauthorized logins without triggering challenge prompts.",
        "mitre_context": "Modify Authentication Process (T1556) under Persistence encompasses adversary changes to identity verification logic, trusted locations, or Conditional Access exclusions to maintain silent access.",
        "steps": [
            "Compare the modified Conditional Access policy JSON diff against the last known-good baseline and revert unauthorized exclusions.",
            "Verify no unapproved named locations, legacy-auth allowances, or group exclusions remain active.",
            "Require phishing-resistant MFA and break-glass alerting for every Conditional Access policy update.",
            "Audit all accounts or groups referenced in the modified policy for concurrent suspicious sign-ins.",
            "Lock down Conditional Access Administrator role eligibility behind PIM multi-approver governance.",
        ],
    },
    "generic": {
        "vector": "correlated cloud telemetry anomalies exceeding SentinelX risk baselines",
        "risk_rationale": "Correlated telemetry indicates behavior inconsistent with baseline cloud identity and control-plane patterns, warranting prompt Tier-2/Tier-3 SOC validation to prevent escalation.",
        "mitre_context": "Activity aligns with documented cloud adversary tradecraft mapped to the referenced MITRE ATT&CK technique.",
        "steps": [
            "Validate the triggering activity directly with the responsible identity owner or workload team.",
            "Revoke untrusted sessions and isolate affected cloud credentials or network paths if unverified.",
            "Correlate adjacent Entra ID, Azure Activity, and Key Vault logs within +/- 2 hours of the incident.",
            "Document investigation findings and transition incident status once containment is verified.",
        ],
    },
}


def _extract_event_dict(event: Any) -> dict[str, Any]:
    """Extract normalized fields from either a dict or ORM SecurityEvent."""
    if isinstance(event, dict):
        getter = event.get
    else:
        getter = lambda key, default=None: getattr(event, key, default)

    ts = getter("timestamp") or getter("time") or ""
    if isinstance(ts, datetime):
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        ts_str = str(ts)

    return {
        "id": str(getter("id") or "unknown"),
        "timestamp": ts_str,
        "user": str(getter("user_principal") or getter("user") or "unknown"),
        "ip": str(getter("source_ip") or getter("ip") or "unknown"),
        "location": str(getter("location") or "Unknown"),
        "action": str(getter("action") or "Unknown action"),
        "outcome": str(getter("outcome") or "Unknown"),
        "risk": int((getter("risk_score") if getter("risk_score") is not None else getter("risk")) or 0),
        "source": str(getter("source") or "Cloud Telemetry"),
        "device": str(getter("device") or "Unknown"),
    }


def _infer_kind(mitre_technique: str, title: str, kind: str | None) -> str:
    """Resolve canonical incident kind from explicit kind, MITRE ID, or title."""
    if kind and kind in _KIND_NARRATIVES:
        return kind
    if mitre_technique in _TECHNIQUE_TO_KIND:
        return _TECHNIQUE_TO_KIND[mitre_technique]
    lower_title = title.lower()
    for candidate in _KIND_NARRATIVES:
        if candidate.replace("_", " ") in lower_title:
            return candidate
    return "generic"


def _compute_composite_risk(severity: str, events: list[dict[str, Any]], mfa_enabled: bool | None) -> int:
    """Calculate deterministic 0-100 risk score from severity, telemetry risk, and MFA posture."""
    severity_base = {"critical": 82, "high": 68, "medium": 48, "low": 25}.get(severity.lower(), 50)
    peak_event_risk = max((e["risk"] for e in events), default=severity_base)
    score = round(0.55 * severity_base + 0.45 * peak_event_risk)
    if mfa_enabled is False:
        score += 8
    return max(10, min(99, score))


def generate_structured_analysis(
    *,
    title: str,
    severity: str,
    mitre_technique: str,
    mitre_tactic: str,
    technique_name: str,
    summary: str,
    recommendation: str,
    events: list[Any] | None = None,
    user_principal: str | None = None,
    kind: str | None = None,
    identity_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a complete, structured SOC investigation report without external LLM calls."""
    normalized_events = [_extract_event_dict(e) for e in (events or [])]
    normalized_events.sort(key=lambda e: e["timestamp"])

    resolved_kind = _infer_kind(mitre_technique, title, kind)
    narrative = _KIND_NARRATIVES[resolved_kind]

    primary_user = user_principal or (normalized_events[0]["user"] if normalized_events else "Unknown identity")
    unique_ips = sorted({e["ip"] for e in normalized_events if e["ip"] and e["ip"] != "unknown"})
    unique_locations = sorted({e["location"] for e in normalized_events if e["location"] and e["location"] != "Unknown"})
    unique_sources = sorted({e["source"] for e in normalized_events if e["source"]})
    unique_devices = sorted({e["device"] for e in normalized_events if e["device"] and e["device"] != "Unknown"})
    peak_risk = max((e["risk"] for e in normalized_events), default=0)
    avg_risk = round(sum(e["risk"] for e in normalized_events) / len(normalized_events), 1) if normalized_events else 0.0

    mfa_enabled = identity_context.get("mfa_enabled") if identity_context else None
    priv_type = identity_context.get("privilege_type") if identity_context else None
    identity_role = identity_context.get("role") if identity_context else None

    composite_score = _compute_composite_risk(severity, normalized_events, mfa_enabled)

    # 1. Executive Summary
    source_label = ", ".join(unique_sources) if unique_sources else "Azure Cloud Telemetry"
    ip_label = ", ".join(unique_ips) if unique_ips else "unattributed network endpoints"
    loc_label = ", ".join(unique_locations) if unique_locations else "unverified geographies"
    executive_summary = (
        f"SentinelX AI Analyst investigated incident '{title}' ({severity.upper()} severity), targeting principal "
        f"{primary_user}. Correlation across {len(normalized_events) or 1} telemetry record(s) from {source_label} "
        f"identified {narrative['vector']}. {summary} Activity originated from {ip_label} ({loc_label}), indicating "
        f"an elevated deviation from established tenant baselines that requires immediate analyst triage."
    )

    # 2. Timeline of Events
    if normalized_events:
        timeline_lines = [
            f"- [{ev['timestamp']}] {ev['source']} | {ev['action']} ({ev['outcome']}) — "
            f"IP: {ev['ip']} ({ev['location']}), Device: {ev['device']}, Risk Score: {ev['risk']}"
            for ev in normalized_events
        ]
    else:
        timeline_lines = [
            f"- [Alert Triggered] SentinelX correlation flagged '{title}' for {primary_user} under {mitre_technique} ({technique_name})."
        ]

    # 3. Indicators of Compromise (IOCs)
    iocs = {
        "principal": primary_user,
        "source_ips": unique_ips or ["N/A"],
        "locations": unique_locations or ["N/A"],
        "devices": unique_devices or ["N/A"],
        "telemetry_sources": unique_sources or ["Azure Telemetry"],
        "peak_event_risk": peak_risk,
        "average_event_risk": avg_risk,
    }

    # 4. Risk Assessment
    posture_notes = []
    if identity_role:
        posture_notes.append(f"assigned directory role '{identity_role}'")
    if priv_type:
        posture_notes.append(f"{priv_type.lower()} privilege assignment")
    if mfa_enabled is not None:
        posture_notes.append("MFA enabled" if mfa_enabled else "MFA NOT enabled")
    posture_clause = f" Identity posture shows {', '.join(posture_notes)}." if posture_notes else ""
    risk_assessment = (
        f"Composite Risk Score: {composite_score}/100 ({severity.upper()}). "
        f"{narrative['risk_rationale']}{posture_clause} "
        f"Telemetry risk signals peaked at {peak_risk}/100 across {len(normalized_events) or 1} correlated event(s)."
    )

    # 5. MITRE ATT&CK Mapping
    mitre_mapping = (
        f"Tactic: {mitre_tactic} | Technique: {mitre_technique} — {technique_name}. "
        f"{narrative['mitre_context']}"
    )

    # 6. Affected Assets and Scope
    scope_items = [
        f"Primary Identity: {primary_user}",
        f"Telemetry Planes: {source_label}",
        f"Observed Origins: {loc_label}",
    ]
    if identity_role:
        scope_items.append(f"Directory Role Exposure: {identity_role}")
    affected_scope = (
        f"Blast radius encompasses identity '{primary_user}' and connected cloud control/data planes ({source_label}). "
        f"Because cloud identities bridge Entra ID authentication, Azure Resource Manager control planes, and SaaS workloads, "
        f"uncontained sessions originating from {ip_label} risk lateral access across linked Northstar Azure subscriptions "
        f"(Northstar-Prod-01, Northstar-SecOps-01, Northstar-Data-01)."
    )

    # 7. Recommended Remediation Steps
    steps = list(narrative["steps"])
    if recommendation and recommendation not in steps:
        steps.append(recommendation)
    numbered_steps = [f"{idx}. {step}" for idx, step in enumerate(steps, start=1)]

    report = "\n\n".join(
        [
            f"### Executive Summary\n{executive_summary}",
            "### Timeline of Events\n" + "\n".join(timeline_lines),
            "### Indicators of Compromise (IOCs)\n"
            + "\n".join(
                [
                    f"- Targeted Principal: {iocs['principal']}",
                    f"- Source IP(s): {', '.join(iocs['source_ips'])}",
                    f"- Geographic Origin(s): {', '.join(iocs['locations'])}",
                    f"- Client Device(s): {', '.join(iocs['devices'])}",
                    f"- Telemetry Sources: {', '.join(iocs['telemetry_sources'])}",
                    f"- Telemetry Risk Peak / Avg: {peak_risk} / {avg_risk}",
                ]
            ),
            f"### Risk Assessment\n{risk_assessment}",
            f"### MITRE ATT&CK Mapping\n{mitre_mapping}",
            "### Affected Assets and Scope\n" + affected_scope + "\n" + "\n".join(f"- {item}" for item in scope_items),
            "### Recommended Remediation Steps\n" + "\n".join(numbered_steps),
        ]
    )

    return {
        "executive_summary": executive_summary,
        "timeline": timeline_lines,
        "indicators_of_compromise": iocs,
        "risk_score": composite_score,
        "risk_assessment": risk_assessment,
        "mitre_attack_mapping": mitre_mapping,
        "affected_assets_and_scope": affected_scope,
        "remediation_steps": numbered_steps,
        "report": report,
    }


def generate_investigation_report(**kwargs: Any) -> str:
    """Generate and return the narrative markdown investigation report string."""
    return generate_structured_analysis(**kwargs)["report"]
