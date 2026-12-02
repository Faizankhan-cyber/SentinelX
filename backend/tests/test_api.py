"""End-to-end API tests covering health, auth gates, overview, events, incidents, identity, audit, and assets."""

from fastapi.testclient import TestClient


def test_health_and_cors_without_auth(client: TestClient):
    res = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "sentinelx-api"
    assert body["database"] == "connected"
    assert res.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_all_protected_endpoints_fail_closed(client: TestClient):
    endpoints = [
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/overview"),
        ("GET", "/api/v1/events"),
        ("GET", "/api/v1/events/evt-1001"),
        ("GET", "/api/v1/incidents"),
        ("GET", "/api/v1/incidents/inc-brute-force-j-mitchell-northstar-io"),
        ("GET", "/api/v1/identity"),
        ("GET", "/api/v1/audit"),
        ("GET", "/api/v1/assets"),
    ]
    for method, path in endpoints:
        res = client.request(method, path)
        assert res.status_code == 401, f"Expected 401 for {method} {path}, got {res.status_code}"


def test_overview_metrics(client: TestClient, analyst_headers: dict[str, str]):
    res = client.get("/api/v1/overview", headers=analyst_headers)
    assert res.status_code == 200
    data = res.json()
    assert data["total_events"] >= 25
    assert data["events_24h"] >= 25
    assert data["total_incidents"] == 6
    assert data["open_incidents"] == 6
    assert data["critical_incidents"] == 2
    assert data["severity_breakdown"] == {"critical": 2, "high": 3, "medium": 1, "low": 0}
    assert len(data["events_by_hour"]) == 24
    assert sum(p["events"] for p in data["events_by_hour"]) == data["total_events"]
    assert 0.0 <= data["identity_risk"] <= 10.0
    assert data["high_risk_identities"] >= 3
    assert 0.0 <= data["coverage"] <= 100.0
    assert data["total_assets"] >= 10


def test_events_pagination_filtering_search_and_detail(
    client: TestClient, analyst_headers: dict[str, str]
):
    # Pagination
    page1 = client.get("/api/v1/events?page=1&limit=10", headers=analyst_headers)
    assert page1.status_code == 200
    p1_data = page1.json()
    assert p1_data["total"] == 30
    assert p1_data["page"] == 1
    assert p1_data["limit"] == 10
    assert p1_data["pages"] == 3
    assert len(p1_data["items"]) == 10

    # Filter by outcome
    failures = client.get("/api/v1/events?outcome=Failure", headers=analyst_headers)
    assert failures.status_code == 200
    assert failures.json()["total"] == 6
    assert all(e["outcome"] == "Failure" for e in failures.json()["items"])

    # Filter by source
    key_vault = client.get("/api/v1/events?source=Azure%20Key%20Vault", headers=analyst_headers)
    assert key_vault.status_code == 200
    assert key_vault.json()["total"] >= 2
    assert all(e["source"] == "Azure Key Vault" for e in key_vault.json()["items"])

    # Search query + min_risk
    search = client.get("/api/v1/events?q=Moscow&min_risk=80", headers=analyst_headers)
    assert search.status_code == 200
    assert search.json()["total"] == 3
    assert all("Moscow" in e["location"] and e["risk_score"] >= 80 for e in search.json()["items"])

    # Single event detail and 404
    detail = client.get("/api/v1/events/evt-1009", headers=analyst_headers)
    assert detail.status_code == 200
    assert detail.json()["user_principal"] == "a.chen@northstar.io"
    assert detail.json()["raw_data"]["unusual_location"] is True

    missing = client.get("/api/v1/events/evt-does-not-exist", headers=analyst_headers)
    assert missing.status_code == 404


def test_incidents_crud_ai_analysis_and_audit_trail(
    client: TestClient,
    admin_headers: dict[str, str],
    analyst_headers: dict[str, str],
):
    # List and verify all 6 seeded MITRE techniques
    listing = client.get("/api/v1/incidents", headers=analyst_headers)
    assert listing.status_code == 200
    items = listing.json()["items"]
    assert listing.json()["total"] == 6
    techniques = {i["mitre_technique"] for i in items}
    assert techniques == {"T1110", "T1078", "T1098", "T1078.004", "T1530", "T1556"}

    # Filter by severity and status
    crit = client.get("/api/v1/incidents?severity=critical", headers=analyst_headers)
    assert crit.status_code == 200
    assert crit.json()["total"] == 2

    investigating = client.get("/api/v1/incidents?status=investigating", headers=analyst_headers)
    assert investigating.status_code == 200
    assert investigating.json()["total"] >= 1

    # Detail view includes AI analysis sections & correlated events
    target_id = items[0]["id"]
    detail = client.get(f"/api/v1/incidents/{target_id}", headers=analyst_headers)
    assert detail.status_code == 200
    det = detail.json()
    assert len(det["events"]) == det["event_count"]
    assert det["event_count"] >= 1
    for section in (
        "Executive Summary",
        "Timeline of Events",
        "Indicators of Compromise",
        "Risk Assessment",
        "MITRE ATT&CK Mapping",
        "Affected Assets and Scope",
        "Recommended Remediation Steps",
    ):
        assert section in det["ai_analysis"]

    # Create custom incident as analyst (auto-generates AI analysis)
    created = client.post(
        "/api/v1/incidents",
        headers=analyst_headers,
        json={
            "title": "Suspicious Token Replay · m.ross",
            "description": "Replay of session cookie detected from external ASN.",
            "severity": "high",
            "mitre_technique": "T1550",
            "mitre_tactic": "Lateral Movement",
            "technique_name": "Use Alternate Authentication Material",
            "recommendation": "Revoke session tokens and enforce token binding.",
            "event_ids": ["evt-1026"],
        },
    )
    assert created.status_code == 201
    created_body = created.json()
    new_id = created_body["id"]
    assert created_body["event_count"] == 1
    assert "Executive Summary" in created_body["ai_analysis"]

    # Update status and validate error handling
    invalid_patch = client.patch(
        f"/api/v1/incidents/{new_id}",
        headers=analyst_headers,
        json={"status": "bogus_status"},
    )
    assert invalid_patch.status_code == 422

    patched = client.patch(
        f"/api/v1/incidents/{new_id}",
        headers=analyst_headers,
        json={"status": "resolved", "assigned_to": "analyst@sentinelx.io"},
    )
    assert patched.status_code == 200
    assert patched.json()["status"] == "resolved"
    assert patched.json()["assigned_to"] == "analyst@sentinelx.io"

    # Regenerate AI report
    reanalyzed = client.post(f"/api/v1/incidents/{new_id}/analyze", headers=analyst_headers)
    assert reanalyzed.status_code == 200
    assert "Recommended Remediation Steps" in reanalyzed.json()["ai_analysis"]

    # Delete as admin
    deleted = client.delete(f"/api/v1/incidents/{new_id}", headers=admin_headers)
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/incidents/{new_id}", headers=admin_headers).status_code == 404

    # Verify audit trail recorded the lifecycle actions
    audit_res = client.get(f"/api/v1/audit?q={new_id}", headers=admin_headers)
    assert audit_res.status_code == 200
    audit_actions = {row["action"] for row in audit_res.json()["items"]}
    assert {"incident.created", "incident.updated", "ai_analyst.report_generated", "incident.deleted"}.issubset(
        audit_actions
    )


def test_identity_audit_and_assets_endpoints(
    client: TestClient, viewer_headers: dict[str, str]
):
    # Identity security endpoint
    ident_res = client.get("/api/v1/identity", headers=viewer_headers)
    assert ident_res.status_code == 200
    ident_data = ident_res.json()
    assert ident_data["total"] == 6
    assert ident_data["summary"]["mfa_disabled"] >= 1

    # Audit trail pagination & search
    audit_res = client.get("/api/v1/audit?page=1&limit=10", headers=viewer_headers)
    assert audit_res.status_code == 200
    audit_data = audit_res.json()
    assert audit_data["total"] >= 15
    assert len(audit_data["items"]) == 10

    # Cloud assets inventory & filters
    assets_res = client.get("/api/v1/assets", headers=viewer_headers)
    assert assets_res.status_code == 200
    assets_data = assets_res.json()
    assert assets_data["total"] >= 10
    assert assets_data["summary"]["subscriptions"] == 3

    kv_assets = client.get("/api/v1/assets?resource_type=Key%20Vault", headers=viewer_headers)
    assert kv_assets.status_code == 200
    assert kv_assets.json()["total"] == 2


def test_attack_simulation_and_containment(
    client: TestClient,
    viewer_headers: dict[str, str],
    analyst_headers: dict[str, str],
):
    # Viewer cannot simulate attacks
    forbidden = client.post(
        "/api/v1/events/simulate",
        headers=viewer_headers,
        json={"scenario": "brute_force"},
    )
    assert forbidden.status_code == 403

    # Analyst simulates a brute force attack and triggers an incident
    sim_res = client.post(
        "/api/v1/events/simulate",
        headers=analyst_headers,
        json={"scenario": "brute_force", "target_user": "alex.morgan@northstar.io"},
    )
    assert sim_res.status_code == 201
    sim_data = sim_res.json()
    assert sim_data["events_created"] == 5
    assert sim_data["incidents_created"] >= 1
    inc_id = sim_data["incident_ids"][0]

    # Analyst executes SOAR containment on the triggered incident
    contain_res = client.post(
        f"/api/v1/incidents/{inc_id}/contain",
        headers=analyst_headers,
        json={"action": "enforce_mfa"},
    )
    assert contain_res.status_code == 200
    assert contain_res.json()["action"] == "enforce_mfa"

    # Verify audit trail recorded containment
    audit_res = client.get(f"/api/v1/audit?q={inc_id}", headers=analyst_headers)
    assert audit_res.status_code == 200
    actions = {row["action"] for row in audit_res.json()["items"]}
    assert "incident.containment.enforce_mfa" in actions
