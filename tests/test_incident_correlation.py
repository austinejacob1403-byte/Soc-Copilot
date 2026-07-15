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
from engines.incident_repository import IncidentRepository, Incident
from engines.alert_trust_engine import AlertTrustEngine


class TestIncidentCorrelation(unittest.TestCase):

    def setUp(self):
        self.engine = AlertPrioritizationEngine()

    def test_deterministic_fingerprint_hashing(self):
        alert1 = AlertObject(
            severity=5,
            host="web-server-01",
            timestamp="2026-07-07T12:00:00.000+0000",
            rule="10002",
            description="Failed SSH Login Attempt",
            user="admin",
            raw={"data": {"srcip": "10.0.0.5"}}
        )
        
        # Identical stable attributes should yield identical fingerprints
        alert2 = AlertObject(
            severity=3,
            host="web-server-01",
            timestamp="2026-07-07T12:01:00.000+0000",
            rule="10002",
            description="Failed SSH Login Attempt",
            user="admin",
            raw={"data": {"srcip": "10.0.0.5"}}
        )
        
        fp1 = self.engine._generate_fingerprint(alert1)
        fp2 = self.engine._generate_fingerprint(alert2)
        
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64, "Fingerprint must be a SHA-256 hex string (64 characters).")

    def test_incident_aggregation_and_representative_evidence(self):
        # 1. First alert creates incident
        alert1 = AlertObject(
            severity=5,
            host="db-host-01",
            timestamp="2026-07-07T12:00:00.000+0000",
            rule="10005",
            description="Failed login attempt",
            user="db_user",
            raw={"data": {"srcip": "192.168.1.100"}}
        )
        
        result1 = self.engine.process(alert1)
        self.assertTrue(result1.requires_llm)
        incident = result1.incident
        self.assertIsNotNone(incident)
        self.assertEqual(incident.occurrence_count, 1)
        self.assertEqual(incident.current_status, "NEW")
        
        # Check initial Representative Evidence
        evidence = incident.representative_evidence
        self.assertIn("db_user", evidence.users)
        self.assertIn("192.168.1.100", evidence.ips)
        
        # 2. Second alert aggregates into same incident without LLM rerun
        alert2 = AlertObject(
            severity=5,
            host="db-host-01",
            timestamp="2026-07-07T12:00:05.000+0000",
            rule="10005",
            description="Failed login attempt",
            user="db_user",
            raw={"data": {"srcip": "192.168.1.100"}}
        )
        
        result2 = self.engine.process(alert2)
        self.assertFalse(result2.requires_llm)
        self.assertEqual(result2.incident.incident_id, incident.incident_id)
        self.assertEqual(result2.incident.occurrence_count, 2)
        self.assertEqual(result2.incident.current_status, "ACTIVE")

    def test_modular_evolution_rules(self):
        # 1. Create incident with low severity
        alert1 = AlertObject(
            severity=3,
            host="web-server-01",
            timestamp="2026-07-07T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user="user-a",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.10"}}
        )
        result1 = self.engine.process(alert1)
        incident = result1.incident
        self.assertEqual(incident.current_severity, 3)
        self.assertEqual(incident.current_status, "NEW")
        
        # 2. Evolve with Severity Increase AND New Evidence
        alert2 = AlertObject(
            severity=8, # severity increases (3 -> 8)
            host="web-server-01",
            timestamp="2026-07-07T12:00:10.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user="user-a", # identical user to keep fingerprint same
            process="malicious-proc", # new evidence process
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.10", "file": "/tmp/malicious.sh"}} # new evidence file
        )
        
        result2 = self.engine.process(alert2)
        self.assertTrue(result2.requires_llm)
        self.assertEqual(result2.incident.current_status, "EVOLVED")
        
        # Check timeline logs for multiple rule triggers
        events = [e["message"] for e in result2.incident.timeline if e["event"] == "INCIDENT_EVOLVED"]
        self.assertTrue(len(events) >= 2, "Expected multiple evolution events to be logged.")
        self.assertTrue(any("SeverityIncreaseRule" in e for e in events))
        self.assertTrue(any("NewEvidenceRule" in e for e in events))

    def test_successful_auth_after_failure_evolution(self):
        # 1. Create failed login incident
        alert1 = AlertObject(
            severity=5,
            host="agent-1",
            timestamp="2026-07-07T12:00:00.000+0000",
            rule="5716",
            description="sshd: Authentication failed",
            user="attacker",
            raw={"rule": {"groups": ["authentication", "invalid_login"]}, "data": {"srcip": "192.168.1.5"}}
        )
        res1 = self.engine.process(alert1)
        self.assertEqual(res1.incident.current_status, "NEW")

        # 2. Correlate successful login for same fingerprint
        alert2 = AlertObject(
            severity=3,
            host="agent-1",
            timestamp="2026-07-07T12:01:00.000+0000",
            rule="5716",
            description="sshd: Successful login",
            user="attacker",
            raw={"rule": {"groups": ["authentication"]}, "data": {"srcip": "192.168.1.5"}}
        )
        
        res2 = self.engine.process(alert2)
        self.assertTrue(res2.requires_llm)
        self.assertEqual(res2.incident.current_status, "EVOLVED")
        
        # Check trust engine score updates and timeline rules
        evolution_rules = [e["message"] for e in res2.incident.timeline if e["event"] == "INCIDENT_EVOLVED"]
        self.assertTrue(any("SuccessfulAuthAfterFailureRule" in r for r in evolution_rules))

    def test_inactivity_timeout_expiration(self):
        # Set short timeout config
        self.engine.inactivity_timeout_seconds = 2.0
        
        alert1 = AlertObject(
            severity=5,
            host="host-1",
            timestamp="2026-07-07T12:00:00.000+0000",
            rule="1001",
            description="Alert A"
        )
        res1 = self.engine.process(alert1)
        inc1_id = res1.incident.incident_id
        
        # Alert arrived within timeout window
        alert2 = AlertObject(
            severity=5,
            host="host-1",
            timestamp="2026-07-07T12:00:01.000+0000",
            rule="1001",
            description="Alert A"
        )
        res2 = self.engine.process(alert2)
        self.assertEqual(res2.incident.incident_id, inc1_id)
        
        # Alert arrived after timeout window (3s difference)
        alert3 = AlertObject(
            severity=5,
            host="host-1",
            timestamp="2026-07-07T12:00:04.000+0000",
            rule="1001",
            description="Alert A"
        )
        res3 = self.engine.process(alert3)
        self.assertNotEqual(res3.incident.incident_id, inc1_id, "Expected new incident after timeout expiration.")


if __name__ == "__main__":
    unittest.main()
