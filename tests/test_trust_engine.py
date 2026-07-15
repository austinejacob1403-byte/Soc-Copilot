import unittest
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from schemas.fusion_schema import FusionOutput
from schemas.report_schema import MitreTechnique, TrustAssessment
from engines.trust_engine import TrustEngine


class TestTrustEngine(unittest.TestCase):

    def setUp(self):
        self.engine = TrustEngine()

    def test_high_trust_scenario(self):
        """
        High Trust Scenario:
        - All report entities are fully supported by telemetry.
        - Expected decision: TRUST.
        """
        fusion_output = FusionOutput(
            summary="Ransomware activity detected on host web-server by user admin with command delete-shadows. Technique is T1486. The process ransomware.exe was executed.",
            mitre_analysis="T1486 Data Encrypted for Impact",
            investigation_steps=["Verify ransomware.exe on host web-server."],
            response_actions=["Isolate host web-server.", "Quarantine process ransomware.exe."],
            findings=["Ransomware incident"],
            evidence=[
                "Host: web-server",
                "Source User: admin",
                "Process: ransomware.exe",
                "Command: delete-shadows",
                "Severity: 10",
                "Technique: T1486"
            ],
            mitre=[
                MitreTechnique(id="T1486", name="Data Encrypted for Impact", reason="Files encrypted")
            ],
            missing_evidence=[]
        )

        result = self.engine.process(fusion_output, severity=10, scenario="RANSOMWARE")

        self.assertEqual(result.analyst_decision, "TRUST")
        self.assertTrue(result.trust_score >= 80, f"Expected trust score >= 80, got {result.trust_score}")
        self.assertEqual(result.grounding, 100.0)
        self.assertEqual(result.hallucination, 0.0)
        self.assertEqual(result.contradiction_rate, 0.0)
        self.assertEqual(result.consistency, 100.0)
        self.assertEqual(result.specificity, 100.0)
        self.assertEqual(result.coverage, 100.0)

    def test_unsupported_speculative_claims(self):
        """
        Unsupported Speculative Claims (Hallucinations):
        - Report mentions an IP address 10.99.99.99 that is not in telemetry.
        - Grounding/Precision should drop, and Hallucination rate should be > 0.
        """
        fusion_output = FusionOutput(
            summary="Suspicious execution on host web-server. Source IP is 10.99.99.99.",
            mitre_analysis="",
            investigation_steps=["Check server status."],
            response_actions=["Isolate host web-server."],
            findings=[],
            evidence=[
                "Host: web-server",
                "Severity: 5",
                "Timestamp: 2026-06-23T12:00:00"
            ],
            mitre=[],
            missing_evidence=["User", "Command"]
        )

        result = self.engine.process(fusion_output, severity=5, scenario="MALWARE")

        # web-server (host) is supported. 10.99.99.99 (IP) is unsupported. Isolate host web-server is supported.
        # Total verifiable claims = 3. Grounding = 66.7%. Hallucination = 33.3%.
        self.assertAlmostEqual(result.grounding, 66.7, places=1)
        self.assertAlmostEqual(result.hallucination, 33.3, places=1)
        self.assertEqual(result.contradiction_rate, 0.0)
        self.assertEqual(result.analyst_decision, "REVIEW")

    def test_contradicted_claims(self):
        """
        Contradicted Claims:
        - Report mentions IP 10.99.99.99 which contradicts telemetry IP 192.168.1.10.
        - Contradiction rate should be > 0.
        """
        fusion_output = FusionOutput(
            summary="Incident details. Attacker IP is 10.99.99.99.",
            mitre_analysis="",
            investigation_steps=[],
            response_actions=["Isolate host web-server."],
            findings=[],
            evidence=[
                "Host: web-server",
                "Agent IP: 192.168.1.10",
                "Severity: 8"
            ],
            mitre=[],
            missing_evidence=[]
        )

        result = self.engine.process(fusion_output, severity=8, scenario="AUTHENTICATION")

        # 10.99.99.99 is refuted by telemetry (since telemetry has IP 192.168.1.10).
        self.assertTrue(result.contradiction_rate > 0.0)
        self.assertEqual(result.analyst_decision, "DON'T TRUST")

    def test_unsupported_recommendation_grounding(self):
        """
        Unsupported Recommendation Grounding:
        - LLM recommends isolating a host dc-01 that is not supported by findings/telemetry.
        - Recommendation should be marked as REFUTED since dc-01 contradicts web-server.
        """
        fusion_output = FusionOutput(
            summary="Suspicious login on host web-server.",
            mitre_analysis="",
            investigation_steps=[],
            response_actions=["Isolate dc-01."],
            findings=[],
            evidence=[
                "Host: web-server",
                "Severity: 12"
            ],
            mitre=[],
            missing_evidence=[]
        )

        result = self.engine.process(fusion_output, severity=12, scenario="AUTHENTICATION")

        # Recommendation targets dc-01, which contradicts the actual host web-server in telemetry.
        # Should be classified as REFUTED recommendation.
        rec_claims = [c for c in result.Explainability["claims"] if c["claim_type"] == "Recommendation"]
        self.assertTrue(len(rec_claims) > 0)
        self.assertEqual(rec_claims[0]["verification_result"], "REFUTED")

    def test_explainability_and_raw_counts(self):
        """
        Explainability & Raw Counts:
        - Ensure all required explainability fields and counts are populated.
        """
        fusion_output = FusionOutput(
            summary="Login failure for user admin on host web-server.",
            mitre_analysis="",
            investigation_steps=[],
            response_actions=[],
            findings=[],
            evidence=[
                "Host: web-server",
                "Source User: admin",
                "Severity: 5"
            ],
            mitre=[],
            missing_evidence=[]
        )

        result = self.engine.process(fusion_output, severity=5, scenario="AUTHENTICATION")

        # Verify raw counts
        self.assertEqual(result.available_entities_count, 2) # host, user
        self.assertEqual(result.referenced_entities_count, 2)
        self.assertEqual(result.generated_entities_count, 2)
        self.assertEqual(result.supported_entities_count, 2)
        self.assertEqual(result.unsupported_entities_count, 0)
        self.assertEqual(result.contradicted_entities_count, 0)
        self.assertEqual(result.entity_precision, 100.0)

        # Verify explainability structure
        self.assertIn("evidence_fidelity", result.explainability)
        self.assertIn("grounding", result.explainability)
        self.assertIn("hallucination", result.explainability)
        self.assertIn("coverage", result.explainability)
        self.assertIn("consistency", result.explainability)
        self.assertIn("specificity", result.explainability)
        self.assertIn("information_density", result.explainability)

        for metric in result.explainability.values():
            self.assertIn("score", metric)
            self.assertIn("positives", metric)
            self.assertIn("negatives", metric)
            self.assertIn("calculation_explanation", metric)
            self.assertIn("supporting_evidence", metric)


if __name__ == "__main__":
    unittest.main()
