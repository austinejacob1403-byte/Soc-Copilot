import unittest
import time
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from schemas.report_schema import AlertObject
from engines.alert_prioritization_engine import AlertPrioritizationEngine


class TestEscalation(unittest.TestCase):

    def setUp(self):
        self.engine = AlertPrioritizationEngine()

    def test_scenario_1_single_failed_ssh_login(self):
        alert = AlertObject(
            severity=5,
            host="agent-login-1",
            timestamp="2026-07-09T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.10.10"}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "NON_COPILOT")
        self.assertEqual(result.incident.occurrence_count, 1)

    def test_scenario_2_three_consecutive_failed_ssh_logins(self):
        alerts = [
            AlertObject(
                severity=5,
                host="agent-login-2",
                timestamp=f"2026-07-09T12:{i*6:02d}:00.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.10.11"}}
            ) for i in range(3)
        ]
        
        # Process first and second attempts (both should be NON_COPILOT initially)
        res1 = self.engine.process(alerts[0])
        self.assertEqual(res1.classification, "NON_COPILOT")
        self.assertEqual(res1.incident.occurrence_count, 1)

        res2 = self.engine.process(alerts[1])
        self.assertEqual(res2.classification, "NON_COPILOT")
        self.assertEqual(res2.incident.occurrence_count, 2)

        # Third attempt triggers authentication brute-force escalation threshold (count >= 3)
        res3 = self.engine.process(alerts[2])
        self.assertEqual(res3.classification, "COPILOT")
        self.assertEqual(res3.incident.occurrence_count, 3)
        self.assertTrue("Authentication brute-force detected" in res3.routing_reason)

    def test_scenario_3_nine_failed_ssh_logins(self):
        alerts = [
            AlertObject(
                severity=5,
                host="agent-login-3",
                timestamp=f"2026-07-09T12:{i*6:02d}:00.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.10.12"}}
            ) for i in range(9)
        ]

        results = []
        for alert in alerts:
            results.append(self.engine.process(alert))

        # Check final result (9th attempt)
        res9 = results[-1]
        self.assertEqual(res9.classification, "COPILOT")
        self.assertEqual(res9.incident.occurrence_count, 9)
        self.assertTrue("Authentication brute-force detected" in res9.routing_reason)

    def test_scenario_4_severity_10_malware_alert(self):
        alert = AlertObject(
            severity=10,
            host="agent-malware-1",
            timestamp="2026-07-09T12:00:00.000+0000",
            rule="10005",
            description="Malware signature match detected",
            raw={"rule": {"groups": ["malware", "virus"]}, "data": {}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "COPILOT")
        self.assertEqual(result.incident.occurrence_count, 1)


    def test_scenario_5_sshd_rule_5760_lateral_movement_override(self):
        alerts = [
            AlertObject(
                severity=5,
                host="agent-login-5",
                timestamp=f"2026-07-09T12:{i*6:02d}:00.000+0000",
                rule="5760",
                description="sshd: authentication failed.",
                raw={"rule": {"groups": ["syslog", "sshd", "authentication_failed"]}, "data": {"srcip": "192.168.10.15"}}
            ) for i in range(3)
        ]
        
        res1 = self.engine.process(alerts[0])
        self.assertEqual(res1.classification, "NON_COPILOT")
        
        res2 = self.engine.process(alerts[1])
        self.assertEqual(res2.classification, "NON_COPILOT")
        
        res3 = self.engine.process(alerts[2])
        self.assertEqual(res3.classification, "COPILOT")
        self.assertTrue("Authentication brute-force detected" in res3.routing_reason)


if __name__ == "__main__":
    unittest.main()
