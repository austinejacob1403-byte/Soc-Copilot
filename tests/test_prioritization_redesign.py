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


class TestPrioritizationRedesign(unittest.TestCase):

    def setUp(self):
        self.engine = AlertPrioritizationEngine()

    def test_nmap_scan_reconnaissance(self):
        alert = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="10001",
            description="Nmap scan detected",
            raw={"rule": {"groups": ["recon"]}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "COPILOT")
        self.assertEqual(result.routing_reason, "Reconnaissance")
        self.assertTrue(result.suspicion_score >= 85)

    def test_ssh_password_guessing_credential_access(self):
        alert = AlertObject(
            severity=10,
            host="agent-2",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5720",
            description="sshd: Password guessing attack detected",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "NON_COPILOT")
        self.assertEqual(result.routing_reason, "Single authentication failure")
        self.assertEqual(result.suspicion_score, 25)

    def test_ssh_brute_force_repeated_attempts_correlation(self):
        # We simulate 3 separate failed login alerts from same source within 5 minutes
        ip = "192.168.5.50"
        alerts = [
            AlertObject(
                severity=5,
                host="agent-3",
                timestamp="2026-06-23T12:00:01.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": ip}}
            ),
            AlertObject(
                severity=5,
                host="agent-3",
                timestamp="2026-06-23T12:00:02.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": ip}}
            ),
            AlertObject(
                severity=5,
                host="agent-3",
                timestamp="2026-06-23T12:00:03.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": ip}}
            )
        ]

        # 1st attempt: single failed login
        res1 = self.engine.process(alerts[0])
        self.assertEqual(res1.classification, "NON_COPILOT")
        self.assertEqual(res1.routing_reason, "Single authentication failure")
        self.assertEqual(res1.suspicion_score, 25)

        # 2nd attempt: single failed login (still count < 3)
        res2 = self.engine.process(alerts[1])
        self.assertEqual(res2.classification, "NON_COPILOT")
        self.assertEqual(res2.routing_reason, "Authentication activity")

        # 3rd attempt: repeated attempts correlated
        res3 = self.engine.process(alerts[2])
        self.assertEqual(res3.classification, "COPILOT")
        self.assertEqual(res3.routing_reason, "Authentication brute-force detected")
        self.assertEqual(res3.suspicion_score, 90)

    def test_single_failed_login_noise(self):
        alert = AlertObject(
            severity=5,
            host="agent-4",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.5.60"}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "NON_COPILOT")
        self.assertEqual(result.routing_reason, "Single authentication failure")
        self.assertEqual(result.suspicion_score, 25)

    def test_successful_login_legitimate(self):
        alert = AlertObject(
            severity=3,
            host="agent-5",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5715",
            description="sshd: Successful login for root",
            raw={"rule": {"groups": ["authentication"]}, "data": {"srcip": "192.168.5.70"}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "NON_COPILOT")
        self.assertEqual(result.routing_reason, "Single authentication failure")
        self.assertEqual(result.suspicion_score, 25)

    def test_malware_detection(self):
        alert = AlertObject(
            severity=7,
            host="agent-6",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="80001",
            description="Trojan horse signature detected",
            raw={"rule": {"groups": ["malware"]}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "COPILOT")
        self.assertEqual(result.routing_reason, "Malware")
        self.assertTrue(result.suspicion_score >= 85)

    def test_privilege_escalation_attempt(self):
        alert = AlertObject(
            severity=9,
            host="agent-7",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="90001",
            description="Sudo incorrect password / Privilege escalation attempt",
            raw={"rule": {"groups": ["sudo", "privilege_escalation"]}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "COPILOT")
        self.assertEqual(result.routing_reason, "Privilege Escalation")
        self.assertTrue(result.suspicion_score >= 85)

    def test_benign_sudo_default(self):
        alert = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="/var/ossec/bin/agent_control -l",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        result = self.engine.process(alert)
        self.assertEqual(result.classification, "NON_COPILOT")
        self.assertEqual(result.routing_reason, "Legitimate successful sudo")
        self.assertEqual(result.suspicion_score, 15)

    def test_repeated_sudo_benign(self):
        alert1 = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="systemctl status",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        alert2 = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="apt update",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        res1 = self.engine.process(alert1)
        res2 = self.engine.process(alert2)
        self.assertEqual(res1.classification, "NON_COPILOT")
        self.assertEqual(res2.classification, "COPILOT")

    def test_strict_user_first_correlation(self):
        failed_login = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user="user-a",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.10"}}
        )
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="ls",
            user="user-b",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        self.engine.process(failed_login)
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "NON_COPILOT")

    def test_host_correlation_fallback(self):
        failed_login = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user=None,
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.10"}}
        )
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="ls",
            user="user-b",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        self.engine.process(failed_login)
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "COPILOT")

    def test_sudo_with_prior_failed_sudo(self):
        failed_sudo = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5401",
            description="Incorrect password for sudo",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"]}}
        )
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="ls",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        self.engine.process(failed_sudo)
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "COPILOT")

    def test_sudo_with_prior_failed_login(self):
        failed_login = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user="admin-user",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.10"}}
        )
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="ls",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        self.engine.process(failed_login)
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "COPILOT")

    def test_sudo_with_correlated_malware(self):
        malware_alert = AlertObject(
            severity=7,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="80001",
            description="Trojan horse signature detected",
            user="admin-user",
            raw={"rule": {"groups": ["malware"]}}
        )
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:01:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="ls",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        self.engine.process(malware_alert)
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "COPILOT")

    def test_sudo_with_suspicious_execution(self):
        successful_sudo = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-06-23T12:00:00.000+0000",
            rule="5402",
            description="Successful sudo to ROOT executed",
            command="nc -lvp 4444",
            user="admin-user",
            raw={"rule": {"groups": ["syslog", "sudo", "privilege_escalation"], "firedtimes": 1}}
        )
        res = self.engine.process(successful_sudo)
        self.assertEqual(res.classification, "COPILOT")

    def test_decision_path_validation(self):
        # Create 3 authentication failures to trigger brute force and verify decision path
        ip = "192.168.10.25"
        alerts = [
            AlertObject(
                severity=5,
                host="agent-dp-1",
                timestamp=f"2026-07-09T12:{i*6:02d}:00.000+0000",
                rule="5716",
                description="sshd: Authentication failed",
                raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": ip}}
            ) for i in range(3)
        ]
        
        res1 = self.engine.process(alerts[0])
        self.assertEqual(res1.decision_path, [
            "Incident Scenario",
            "Authentication",
            "Occurrences = 1",
            "Authentication Threshold >=3",
            "Classification = NON_COPILOT"
        ])
        
        # Process second alert
        self.engine.process(alerts[1])
        
        res3 = self.engine.process(alerts[2])
        self.assertEqual(res3.decision_path, [
            "Incident Scenario",
            "Authentication",
            "Occurrences = 3",
            "Authentication Threshold >=3",
            "Classification = COPILOT"
        ])


if __name__ == "__main__":
    unittest.main()
