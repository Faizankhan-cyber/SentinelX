"""Tests for the SentinelX deterministic threat detection engine."""

from app.detection import detect


def test_brute_force_rule_and_threshold():
    # 4 failures should not trigger brute_force
    four_failures = [
        {"id": f"e-{i}", "user": "u@example.com", "outcome": "Failure", "ip": "1.2.3.4"}
        for i in range(4)
    ]
    assert not any(a["technique"] == "T1110" for a in detect(four_failures))

    # 5 failures should trigger critical T1110 brute_force
    five_failures = four_failures + [
        {"id": "e-4", "user": "u@example.com", "outcome": "Failure", "ip": "1.2.3.4"}
    ]
    alerts = detect(five_failures)
    bf = next(a for a in alerts if a["technique"] == "T1110")
    assert bf["severity"] == "critical"
    assert bf["tactic"] == "Credential Access"
    assert bf["technique_name"] == "Brute Force"
    assert bf["event_count"] == 5
    assert len(bf["event_ids"]) == 5


def test_suspicious_login_high_risk_unusual_location():
    alerts = detect(
        [
            {
                "id": "evt-sl-1",
                "user_principal": "a.chen@northstar.io",
                "source_ip": "91.234.99.21",
                "location": "Moscow, RU",
                "action": "Interactive sign-in",
                "outcome": "Success",
                "risk_score": 96,
                "device": "Windows · unmanaged",
            }
        ]
    )
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["technique"] == "T1078"
    assert alert["technique_name"] == "Valid Accounts"
    assert alert["tactic"] == "Initial Access"
    assert alert["severity"] == "high"

    # Trusted location with low risk must not trigger
    assert (
        detect(
            [
                {
                    "user_principal": "m.ross@northstar.io",
                    "location": "New York, US",
                    "action": "Interactive sign-in",
                    "outcome": "Success",
                    "risk_score": 15,
                    "device": "MacOS · compliant",
                }
            ]
        )
        == []
    )


def test_privilege_escalation_detected_and_failure_ignored():
    alerts = detect(
        [
            {
                "user": "svc-deploy@northstar.io",
                "action": "Global Administrator role assigned",
                "outcome": "Success",
                "location": "Azure East US",
                "risk": 78,
            }
        ]
    )
    assert len(alerts) == 1
    assert alerts[0]["technique"] == "T1098"
    assert alerts[0]["tactic"] == "Privilege Escalation"
    assert alerts[0]["severity"] == "critical"

    # Failed privilege escalation attempt should not trigger T1098
    assert (
        detect(
            [
                {
                    "user": "svc-deploy@northstar.io",
                    "action": "Global Administrator role assigned",
                    "outcome": "Failure",
                    "risk": 20,
                }
            ]
        )
        == []
    )


def test_abnormal_activity_multiple_ips():
    # Two IPs across 3 events should not trigger T1078.004
    two_ips = [
        {"user": "p.singh@northstar.io", "ip": "10.0.0.1", "outcome": "Success", "risk": 10},
        {"user": "p.singh@northstar.io", "ip": "10.0.0.2", "outcome": "Success", "risk": 10},
        {"user": "p.singh@northstar.io", "ip": "10.0.0.1", "outcome": "Success", "risk": 10},
    ]
    assert detect(two_ips) == []

    # Three distinct IPs triggers T1078.004 medium
    three_ips = two_ips + [
        {"user": "p.singh@northstar.io", "ip": "198.51.100.77", "outcome": "Success", "risk": 30}
    ]
    alerts = detect(three_ips)
    assert len(alerts) == 1
    assert alerts[0]["technique"] == "T1078.004"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["event_count"] == 4


def test_data_exfiltration_indicators():
    alerts = detect(
        [
            {
                "id": "evt-exf-1",
                "user_principal": "a.chen@northstar.io",
                "source_ip": "91.234.99.21",
                "location": "New York, US",
                "action": "Blob storage bulk download",
                "outcome": "Success",
                "risk_score": 82,
                "source": "Azure Activity",
                "raw_data": {"bytes_transferred": 2500000000},
            }
        ]
    )
    assert any(a["technique"] == "T1530" and a["severity"] == "high" for a in alerts)

    # Routine single low-risk Key Vault list from trusted location should NOT alert
    assert (
        detect(
            [
                {
                    "user_principal": "m.ross@northstar.io",
                    "source_ip": "10.20.6.14",
                    "location": "New York, US",
                    "action": "Key Vault secret listed",
                    "outcome": "Success",
                    "risk_score": 18,
                }
            ]
        )
        == []
    )


def test_persistence_conditional_access_change():
    alerts = detect(
        [
            {
                "id": "evt-ca-1",
                "user_principal": "k.wilson@northstar.io",
                "source_ip": "10.20.8.12",
                "location": "San Francisco, US",
                "action": "Conditional access policy updated",
                "outcome": "Success",
                "risk_score": 64,
            }
        ]
    )
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["technique"] == "T1556"
    assert alert["technique_name"] == "Modify Authentication Process"
    assert alert["tactic"] == "Persistence"
    assert alert["severity"] == "high"
    for key in (
        "id",
        "title",
        "severity",
        "user",
        "technique",
        "technique_name",
        "tactic",
        "summary",
        "event_count",
        "recommendation",
        "status",
        "created_at",
    ):
        assert key in alert


def test_benign_and_empty_events_produce_no_alerts():
    assert detect([]) == []
    assert detect([{"user": "u", "outcome": "Success", "risk": 2, "ip": "10.0.0.1"}]) == []
