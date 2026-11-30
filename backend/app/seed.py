"""Realistic deterministic Azure/Entra ID seed data generator for SentinelX."""

from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from .ai_analyst import generate_investigation_report
from .auth import hash_password
from .detection import detect
from .models import AuditLog, CloudAsset, Identity, Incident, SecurityEvent, User


def seed_database(db: Session, *, force: bool = False) -> bool:
    """Populate SQLite tables with realistic cloud security telemetry if empty."""
    if not force and db.query(User).first() is not None:
        return False

    now = datetime.now(timezone.utc).replace(microsecond=0)

    def ago(hours: int = 0, minutes: int = 0, seconds: int = 0) -> datetime:
        return now - timedelta(hours=hours, minutes=minutes, seconds=seconds)

    # 1. Seed default application users (admin, analyst, viewer)
    admin_user = User(
        id="usr-admin-01",
        email="admin@sentinelx.io",
        password_hash=hash_password("admin123"),
        full_name="Sarah Chen",
        role="admin",
        is_active=True,
        created_at=ago(hours=720),
    )
    analyst_user = User(
        id="usr-analyst-01",
        email="analyst@sentinelx.io",
        password_hash=hash_password("analyst123"),
        full_name="Marcus Vance",
        role="analyst",
        is_active=True,
        created_at=ago(hours=720),
    )
    viewer_user = User(
        id="usr-viewer-01",
        email="viewer@sentinelx.io",
        password_hash=hash_password("viewer123"),
        full_name="Elena Rostova",
        role="viewer",
        is_active=True,
        created_at=ago(hours=360),
    )
    db.add_all([admin_user, analyst_user, viewer_user])
    db.flush()

    # 2. Seed 6 monitored cloud identities
    identities = [
        Identity(
            id="idn-svc-deploy",
            user_principal="svc-deploy@northstar.io",
            display_name="Deploy Automation SPN",
            role="Global Administrator",
            risk_level="critical",
            last_active=ago(minutes=12),
            mfa_enabled=False,
            privilege_type="Standing",
        ),
        Identity(
            id="idn-a-chen",
            user_principal="a.chen@northstar.io",
            display_name="Alex Chen",
            role="User Administrator",
            risk_level="high",
            last_active=ago(minutes=18),
            mfa_enabled=True,
            privilege_type="Eligible",
        ),
        Identity(
            id="idn-j-mitchell",
            user_principal="j.mitchell@northstar.io",
            display_name="Jordan Mitchell",
            role="Security Reader",
            risk_level="high",
            last_active=ago(minutes=6),
            mfa_enabled=True,
            privilege_type="Standing",
        ),
        Identity(
            id="idn-k-wilson",
            user_principal="k.wilson@northstar.io",
            display_name="Kara Wilson",
            role="Conditional Access Administrator",
            risk_level="medium",
            last_active=ago(minutes=42),
            mfa_enabled=True,
            privilege_type="Eligible",
        ),
        Identity(
            id="idn-m-ross",
            user_principal="m.ross@northstar.io",
            display_name="Morgan Ross",
            role="Key Vault Contributor",
            risk_level="low",
            last_active=ago(hours=1, minutes=15),
            mfa_enabled=True,
            privilege_type="Eligible",
        ),
        Identity(
            id="idn-p-singh",
            user_principal="p.singh@northstar.io",
            display_name="Priya Singh",
            role="Application Developer",
            risk_level="medium",
            last_active=ago(minutes=34),
            mfa_enabled=True,
            privilege_type="Eligible",
        ),
    ]
    db.add_all(identities)
    identity_by_principal = {i.user_principal: i for i in identities}

    # 3. Seed 30 realistic security events spanning Entra ID, Azure Activity, M365, Azure Key Vault
    raw_events = [
        # j.mitchell@northstar.io -> 6 failed sign-ins (brute_force T1110) + 2 normal events
        {
            "id": "evt-1001",
            "timestamp": ago(minutes=4),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 92,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50126", "failure_reason": "Invalid username or password", "client_app": "Browser", "app_display_name": "Microsoft Azure Portal"},
        },
        {
            "id": "evt-1002",
            "timestamp": ago(minutes=5),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 89,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50126", "failure_reason": "Invalid username or password", "client_app": "Browser", "app_display_name": "Microsoft Azure Portal"},
        },
        {
            "id": "evt-1003",
            "timestamp": ago(minutes=6),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 88,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50126", "failure_reason": "Invalid username or password", "client_app": "Browser", "app_display_name": "Microsoft 365"},
        },
        {
            "id": "evt-1004",
            "timestamp": ago(minutes=7),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 85,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50126", "failure_reason": "Invalid username or password", "client_app": "Mobile Apps and Desktop clients"},
        },
        {
            "id": "evt-1005",
            "timestamp": ago(minutes=8),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 82,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50053", "failure_reason": "Sign-in blocked by smart lockout"},
        },
        {
            "id": "evt-1006",
            "timestamp": ago(minutes=9),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "185.220.101.44",
            "location": "Bucharest, RO",
            "action": "Interactive sign-in",
            "outcome": "Failure",
            "risk_score": 81,
            "source": "Entra ID",
            "device": "Unknown Linux",
            "raw_data": {"error_code": "50126", "failure_reason": "Invalid username or password"},
        },
        {
            "id": "evt-1007",
            "timestamp": ago(hours=3, minutes=20),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "10.20.4.15",
            "location": "Chicago, US",
            "action": "MFA challenge",
            "outcome": "Success",
            "risk_score": 11,
            "source": "Entra ID",
            "device": "Windows · compliant",
            "raw_data": {"mfa_method": "Microsoft Authenticator", "conditional_access_status": "success"},
        },
        {
            "id": "evt-1008",
            "timestamp": ago(hours=5, minutes=45),
            "user_principal": "j.mitchell@northstar.io",
            "source_ip": "10.20.4.15",
            "location": "Chicago, US",
            "action": "Microsoft Graph API read",
            "outcome": "Success",
            "risk_score": 9,
            "source": "Entra ID",
            "device": "Windows · compliant",
            "raw_data": {"api_endpoint": "/v1.0/security/alerts_v2", "app_display_name": "SentinelX Console"},
        },
        # a.chen@northstar.io -> suspicious_login (T1078) + data_exfiltration (T1530) + normal baseline
        {
            "id": "evt-1009",
            "timestamp": ago(minutes=18),
            "user_principal": "a.chen@northstar.io",
            "source_ip": "91.234.99.21",
            "location": "Moscow, RU",
            "action": "Interactive sign-in",
            "outcome": "Success",
            "risk_score": 96,
            "source": "Entra ID",
            "device": "Windows · unmanaged",
            "raw_data": {"unusual_location": True, "risk_state": "atRisk", "conditional_access_status": "notApplied"},
        },
        {
            "id": "evt-1010",
            "timestamp": ago(minutes=16),
            "user_principal": "a.chen@northstar.io",
            "source_ip": "91.234.99.21",
            "location": "Moscow, RU",
            "action": "Mailbox access",
            "outcome": "Success",
            "risk_score": 91,
            "source": "Microsoft 365",
            "device": "Windows · unmanaged",
            "raw_data": {"workload": "ExchangeOnline", "operation": "MailItemsAccessed", "item_count": 412},
        },
        {
            "id": "evt-1011",
            "timestamp": ago(minutes=14),
            "user_principal": "a.chen@northstar.io",
            "source_ip": "91.234.99.21",
            "location": "Moscow, RU",
            "action": "Blob storage bulk download",
            "outcome": "Success",
            "risk_score": 88,
            "source": "Azure Activity",
            "device": "Windows · unmanaged",
            "raw_data": {"storage_account": "stnorthstardatalake", "container": "finance-exports", "bytes_transferred": 2450000000},
        },
        {
            "id": "evt-1012",
            "timestamp": ago(hours=6, minutes=10),
            "user_principal": "a.chen@northstar.io",
            "source_ip": "10.20.5.18",
            "location": "New York, US",
            "action": "Interactive sign-in",
            "outcome": "Success",
            "risk_score": 14,
            "source": "Entra ID",
            "device": "MacOS · compliant",
            "raw_data": {"conditional_access_status": "success", "mfa_satisfied": True},
        },
        {
            "id": "evt-1013",
            "timestamp": ago(hours=8, minutes=30),
            "user_principal": "a.chen@northstar.io",
            "source_ip": "10.20.5.18",
            "location": "New York, US",
            "action": "User profile queried",
            "outcome": "Success",
            "risk_score": 8,
            "source": "Microsoft 365",
            "device": "MacOS · compliant",
            "raw_data": {"workload": "EntraAdminPortal", "operation": "Get-MgUser"},
        },
        # svc-deploy@northstar.io -> privilege_escalation (T1098) + normal operations
        {
            "id": "evt-1014",
            "timestamp": ago(minutes=24),
            "user_principal": "svc-deploy@northstar.io",
            "source_ip": "10.10.4.20",
            "location": "Azure East US",
            "action": "Global Administrator role assigned",
            "outcome": "Success",
            "risk_score": 78,
            "source": "Azure Activity",
            "device": "Azure CLI",
            "raw_data": {"target_principal": "svc-deploy@northstar.io", "role_definition_id": "62e90394-69f5-4237-9190-012177145e10", "change_ticket": None},
        },
        {
            "id": "evt-1015",
            "timestamp": ago(hours=2, minutes=15),
            "user_principal": "svc-deploy@northstar.io",
            "source_ip": "10.10.4.20",
            "location": "Azure East US",
            "action": "ARM deployment template validated",
            "outcome": "Success",
            "risk_score": 16,
            "source": "Azure Activity",
            "device": "Azure CLI",
            "raw_data": {"subscription": "Northstar-Prod-01", "resource_group": "rg-prod-core"},
        },
        {
            "id": "evt-1016",
            "timestamp": ago(hours=7, minutes=5),
            "user_principal": "svc-deploy@northstar.io",
            "source_ip": "10.10.4.20",
            "location": "Azure East US",
            "action": "Key Vault certificate retrieved",
            "outcome": "Success",
            "risk_score": 21,
            "source": "Azure Key Vault",
            "device": "Azure Pipeline Agent",
            "raw_data": {"vault_name": "kv-prod-secrets-01", "object_type": "Certificate"},
        },
        {
            "id": "evt-1017",
            "timestamp": ago(hours=11, minutes=40),
            "user_principal": "svc-deploy@northstar.io",
            "source_ip": "10.10.4.20",
            "location": "Azure East US",
            "action": "Non-interactive service token issued",
            "outcome": "Success",
            "risk_score": 12,
            "source": "Entra ID",
            "device": "Azure Pipeline Agent",
            "raw_data": {"grant_type": "client_credentials", "app_id": "a7f2b912-1194-41c8"},
        },
        # k.wilson@northstar.io -> persistence (T1556) + normal operations
        {
            "id": "evt-1018",
            "timestamp": ago(minutes=42),
            "user_principal": "k.wilson@northstar.io",
            "source_ip": "10.20.8.12",
            "location": "San Francisco, US",
            "action": "Conditional access policy updated",
            "outcome": "Success",
            "risk_score": 68,
            "source": "Entra ID",
            "device": "Windows · compliant",
            "raw_data": {"policy_name": "Require-MFA-All-Users", "change": "Added group exclusion grp-legacy-sync", "operation": "Update conditional access policy"},
        },
        {
            "id": "evt-1019",
            "timestamp": ago(hours=4, minutes=12),
            "user_principal": "k.wilson@northstar.io",
            "source_ip": "10.20.8.12",
            "location": "San Francisco, US",
            "action": "MFA challenge",
            "outcome": "Success",
            "risk_score": 9,
            "source": "Entra ID",
            "device": "Windows · compliant",
            "raw_data": {"mfa_method": "FIDO2 Security Key", "conditional_access_status": "success"},
        },
        {
            "id": "evt-1020",
            "timestamp": ago(hours=9, minutes=50),
            "user_principal": "k.wilson@northstar.io",
            "source_ip": "10.20.8.12",
            "location": "San Francisco, US",
            "action": "Security baseline report generated",
            "outcome": "Success",
            "risk_score": 6,
            "source": "Azure Activity",
            "device": "Windows · compliant",
            "raw_data": {"subscription": "Northstar-SecOps-01", "compliance_score": 94.2},
        },
        {
            "id": "evt-1021",
            "timestamp": ago(hours=14, minutes=20),
            "user_principal": "k.wilson@northstar.io",
            "source_ip": "10.20.8.12",
            "location": "San Francisco, US",
            "action": "Microsoft Defender policy viewed",
            "outcome": "Success",
            "risk_score": 5,
            "source": "Microsoft 365",
            "device": "Windows · compliant",
            "raw_data": {"workload": "DefenderForCloud", "operation": "PolicyRead"},
        },
        # p.singh@northstar.io -> 4 events across 3 distinct IPs (abnormal_activity T1078.004)
        {
            "id": "evt-1022",
            "timestamp": ago(minutes=34),
            "user_principal": "p.singh@northstar.io",
            "source_ip": "198.51.100.77",
            "location": "Frankfurt, DE",
            "action": "REST API call to App Service",
            "outcome": "Success",
            "risk_score": 54,
            "source": "Azure Activity",
            "device": "MacOS · unmanaged",
            "raw_data": {"resource": "app-customer-portal", "http_method": "GET", "status_code": 200},
        },
        {
            "id": "evt-1023",
            "timestamp": ago(hours=1, minutes=48),
            "user_principal": "p.singh@northstar.io",
            "source_ip": "172.16.42.19",
            "location": "Seattle, US",
            "action": "App Service configuration read",
            "outcome": "Success",
            "risk_score": 28,
            "source": "Azure Activity",
            "device": "MacOS · compliant",
            "raw_data": {"resource": "app-auth-gateway", "subscription": "Northstar-Prod-01"},
        },
        {
            "id": "evt-1024",
            "timestamp": ago(hours=3, minutes=5),
            "user_principal": "p.singh@northstar.io",
            "source_ip": "10.10.1.33",
            "location": "Azure West US",
            "action": "MFA challenge",
            "outcome": "Success",
            "risk_score": 7,
            "source": "Entra ID",
            "device": "iOS · compliant",
            "raw_data": {"mfa_method": "Microsoft Authenticator", "conditional_access_status": "success"},
        },
        {
            "id": "evt-1025",
            "timestamp": ago(hours=10, minutes=15),
            "user_principal": "p.singh@northstar.io",
            "source_ip": "10.10.1.33",
            "location": "Azure West US",
            "action": "Interactive sign-in",
            "outcome": "Success",
            "risk_score": 10,
            "source": "Entra ID",
            "device": "MacOS · compliant",
            "raw_data": {"app_display_name": "Azure DevOps", "conditional_access_status": "success"},
        },
        # m.ross@northstar.io -> 5 normal baseline events (no alerts)
        {
            "id": "evt-1026",
            "timestamp": ago(hours=1, minutes=15),
            "user_principal": "m.ross@northstar.io",
            "source_ip": "10.20.6.14",
            "location": "New York, US",
            "action": "Key Vault secret listed",
            "outcome": "Success",
            "risk_score": 18,
            "source": "Azure Key Vault",
            "device": "MacOS · compliant",
            "raw_data": {"vault_name": "kv-prod-secrets-01", "operation": "SecretList"},
        },
        {
            "id": "evt-1027",
            "timestamp": ago(hours=4, minutes=30),
            "user_principal": "m.ross@northstar.io",
            "source_ip": "10.20.6.14",
            "location": "New York, US",
            "action": "Storage account accessed",
            "outcome": "Success",
            "risk_score": 12,
            "source": "Azure Activity",
            "device": "MacOS · compliant",
            "raw_data": {"storage_account": "stnorthstarbackups", "operation": "GetBlobProperties"},
        },
        {
            "id": "evt-1028",
            "timestamp": ago(hours=12, minutes=10),
            "user_principal": "m.ross@northstar.io",
            "source_ip": "10.20.6.14",
            "location": "New York, US",
            "action": "Key Vault key metadata read",
            "outcome": "Success",
            "risk_score": 14,
            "source": "Azure Key Vault",
            "device": "MacOS · compliant",
            "raw_data": {"vault_name": "kv-signing-keys-02", "operation": "KeyGet"},
        },
        {
            "id": "evt-1029",
            "timestamp": ago(hours=16, minutes=22),
            "user_principal": "m.ross@northstar.io",
            "source_ip": "10.20.6.14",
            "location": "New York, US",
            "action": "Azure Monitor metrics queried",
            "outcome": "Success",
            "risk_score": 9,
            "source": "Azure Activity",
            "device": "MacOS · compliant",
            "raw_data": {"subscription": "Northstar-Prod-01", "operation": "MetricsRead"},
        },
        {
            "id": "evt-1030",
            "timestamp": ago(hours=20, minutes=40),
            "user_principal": "m.ross@northstar.io",
            "source_ip": "10.20.6.14",
            "location": "New York, US",
            "action": "MFA challenge",
            "outcome": "Success",
            "risk_score": 6,
            "source": "Entra ID",
            "device": "iOS · compliant",
            "raw_data": {"mfa_method": "Microsoft Authenticator", "conditional_access_status": "success"},
        },
    ]

    event_models = [SecurityEvent(**item) for item in raw_events]
    db.add_all(event_models)
    db.flush()
    event_by_id = {ev.id: ev for ev in event_models}

    # 4. Run detection engine and create incidents + AI analyst reports + incident_events links
    detected_alerts = detect(raw_events)
    initial_workflow_overrides = {
        "brute_force": ("investigating", analyst_user.email),
        "privilege_escalation": ("open", admin_user.email),
    }

    incident_models: list[Incident] = []
    for alert in detected_alerts:
        correlated = [event_by_id[eid] for eid in alert["event_ids"] if eid in event_by_id]
        ident = identity_by_principal.get(alert["user"])
        identity_ctx = (
            {
                "role": ident.role,
                "mfa_enabled": ident.mfa_enabled,
                "privilege_type": ident.privilege_type,
            }
            if ident
            else None
        )
        analysis_text = generate_investigation_report(
            title=alert["title"],
            severity=alert["severity"],
            mitre_technique=alert["technique"],
            mitre_tactic=alert["tactic"],
            technique_name=alert["technique_name"],
            summary=alert["summary"],
            recommendation=alert["recommendation"],
            events=correlated,
            user_principal=alert["user"],
            kind=alert["kind"],
            identity_context=identity_ctx,
        )
        status_val, assignee = initial_workflow_overrides.get(alert["kind"], ("open", None))
        inc = Incident(
            id=alert["id"],
            title=alert["title"],
            description=alert["summary"],
            severity=alert["severity"],
            status=status_val,
            assigned_to=assignee,
            mitre_technique=alert["technique"],
            mitre_tactic=alert["tactic"],
            technique_name=alert["technique_name"],
            event_count=len(correlated),
            recommendation=alert["recommendation"],
            ai_analysis=analysis_text,
            created_at=ago(minutes=2),
            updated_at=ago(minutes=1),
        )
        inc.events = correlated
        incident_models.append(inc)

    db.add_all(incident_models)
    db.flush()

    # 5. Seed 12 cloud assets across 3 Azure subscriptions
    cloud_assets = [
        CloudAsset(id="ast-vm-01", name="vm-prod-api-01", resource_type="Virtual Machine", region="eastus", status="healthy", risk_level="low", subscription="Northstar-Prod-01"),
        CloudAsset(id="ast-vm-02", name="vm-jumpbox-sec-01", resource_type="Virtual Machine", region="eastus", status="warning", risk_level="medium", subscription="Northstar-SecOps-01"),
        CloudAsset(id="ast-st-01", name="stnorthstardatalake", resource_type="Storage Account", region="eastus2", status="at_risk", risk_level="high", subscription="Northstar-Data-01"),
        CloudAsset(id="ast-st-02", name="stnorthstarbackups", resource_type="Storage Account", region="westus2", status="healthy", risk_level="low", subscription="Northstar-Data-01"),
        CloudAsset(id="ast-kv-01", name="kv-prod-secrets-01", resource_type="Key Vault", region="eastus", status="healthy", risk_level="low", subscription="Northstar-Prod-01"),
        CloudAsset(id="ast-kv-02", name="kv-signing-keys-02", resource_type="Key Vault", region="westeurope", status="warning", risk_level="medium", subscription="Northstar-SecOps-01"),
        CloudAsset(id="ast-app-01", name="app-customer-portal", resource_type="App Service", region="eastus", status="warning", risk_level="medium", subscription="Northstar-Prod-01"),
        CloudAsset(id="ast-app-02", name="app-auth-gateway", resource_type="App Service", region="westus2", status="healthy", risk_level="low", subscription="Northstar-Prod-01"),
        CloudAsset(id="ast-sql-01", name="sqldb-orders-prod", resource_type="SQL Database", region="eastus", status="healthy", risk_level="low", subscription="Northstar-Data-01"),
        CloudAsset(id="ast-sql-02", name="sqldb-telemetry-dw", resource_type="SQL Database", region="eastus2", status="healthy", risk_level="low", subscription="Northstar-Data-01"),
        CloudAsset(id="ast-aks-01", name="aks-prod-cluster-01", resource_type="Kubernetes Cluster", region="eastus", status="at_risk", risk_level="critical", subscription="Northstar-Prod-01"),
        CloudAsset(id="ast-nsg-01", name="nsg-prod-perimeter", resource_type="Network Security Group", region="eastus", status="healthy", risk_level="low", subscription="Northstar-SecOps-01"),
    ]
    db.add_all(cloud_assets)

    # 6. Seed 16 realistic audit log entries
    audit_entries = [
        AuditLog(id="aud-1001", user_id=admin_user.id, action="auth.login", resource_type="user", resource_id=admin_user.id, details={"method": "jwt", "role": "admin"}, ip_address="10.20.1.10", timestamp=ago(hours=8)),
        AuditLog(id="aud-1002", user_id=analyst_user.id, action="auth.login", resource_type="user", resource_id=analyst_user.id, details={"method": "jwt", "role": "analyst"}, ip_address="10.20.1.24", timestamp=ago(hours=7, minutes=30)),
        AuditLog(id="aud-1003", user_id=admin_user.id, action="detection.scan_executed", resource_type="detection_engine", resource_id="rules-v2", details={"events_evaluated": 30, "incidents_generated": len(incident_models)}, ip_address="10.20.1.10", timestamp=ago(hours=6, minutes=15)),
        AuditLog(id="aud-1004", user_id=analyst_user.id, action="incident.status_updated", resource_type="incident", resource_id="inc-brute-force-j-mitchell-northstar-io", details={"old_status": "open", "new_status": "investigating", "assigned_to": analyst_user.email}, ip_address="10.20.1.24", timestamp=ago(hours=5, minutes=40)),
        AuditLog(id="aud-1005", user_id=admin_user.id, action="incident.assigned", resource_type="incident", resource_id="inc-privilege-escalation-svc-deploy-northstar-io", details={"assigned_to": admin_user.email, "severity": "critical"}, ip_address="10.20.1.10", timestamp=ago(hours=5)),
        AuditLog(id="aud-1006", user_id=analyst_user.id, action="ai_analyst.report_generated", resource_type="incident", resource_id="inc-suspicious-login-a-chen-northstar-io", details={"technique": "T1078", "model": "deterministic-soc-v2"}, ip_address="10.20.1.24", timestamp=ago(hours=4, minutes=20)),
        AuditLog(id="aud-1007", user_id=admin_user.id, action="identity.privilege_review", resource_type="identity", resource_id="idn-svc-deploy", details={"finding": "Standing Global Administrator without MFA"}, ip_address="10.20.1.10", timestamp=ago(hours=3, minutes=50)),
        AuditLog(id="aud-1008", user_id=analyst_user.id, action="events.exported", resource_type="security_event", resource_id="batch-24h", details={"format": "json", "record_count": 30}, ip_address="10.20.1.24", timestamp=ago(hours=3, minutes=10)),
        AuditLog(id="aud-1009", user_id=admin_user.id, action="asset.posture_checked", resource_type="cloud_asset", resource_id="ast-st-01", details={"subscription": "Northstar-Data-01", "risk_level": "high"}, ip_address="10.20.1.10", timestamp=ago(hours=2, minutes=45)),
        AuditLog(id="aud-1010", user_id=analyst_user.id, action="identity.session_reviewed", resource_type="identity", resource_id="idn-a-chen", details={"source_ip": "91.234.99.21", "location": "Moscow, RU"}, ip_address="10.20.1.24", timestamp=ago(hours=2, minutes=10)),
        AuditLog(id="aud-1011", user_id=admin_user.id, action="policy.ca_baseline_verified", resource_type="conditional_access", resource_id="Require-MFA-All-Users", details={"status": "drift_detected"}, ip_address="10.20.1.10", timestamp=ago(hours=1, minutes=45)),
        AuditLog(id="aud-1012", user_id=analyst_user.id, action="incident.evidence_correlated", resource_type="incident", resource_id="inc-data-exfiltration-a-chen-northstar-io", details={"correlated_events": 2, "technique": "T1530"}, ip_address="10.20.1.24", timestamp=ago(hours=1, minutes=20)),
        AuditLog(id="aud-1013", user_id=admin_user.id, action="asset.vulnerability_scan", resource_type="cloud_asset", resource_id="ast-aks-01", details={"subscription": "Northstar-Prod-01", "status": "at_risk"}, ip_address="10.20.1.10", timestamp=ago(minutes=55)),
        AuditLog(id="aud-1014", user_id=analyst_user.id, action="events.filtered_query", resource_type="security_event", resource_id="query-failures", details={"outcome": "Failure", "matches": 6}, ip_address="10.20.1.24", timestamp=ago(minutes=35)),
        AuditLog(id="aud-1015", user_id=admin_user.id, action="auth.token_refreshed", resource_type="user", resource_id=admin_user.id, details={"grant": "refresh_token"}, ip_address="10.20.1.10", timestamp=ago(minutes=18)),
        AuditLog(id="aud-1016", user_id=analyst_user.id, action="incident.playbook_opened", resource_type="incident", resource_id="inc-brute-force-j-mitchell-northstar-io", details={"playbook": "T1110-Containment"}, ip_address="10.20.1.24", timestamp=ago(minutes=5)),
    ]
    db.add_all(audit_entries)

    db.commit()
    return True
