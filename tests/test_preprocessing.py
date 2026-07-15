import sys
import unittest
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from engines.trust_engine import (
    normalize_entity,
    extract_security_entities,
    verify_entity_match,
    TrustEngine
)
from schemas.fusion_schema import FusionOutput
from schemas.report_schema import LLMTrustInput, MitreTechnique

class TestPreprocessingAndVerification(unittest.TestCase):

    def setUp(self):
        self.engine = TrustEngine()

    def test_user_normalization(self):
        # 1. Domain prefix stripping
        self.assertEqual(normalize_entity("domain\\john", "users"), "john")
        self.assertEqual(normalize_entity("DOMAIN\\john", "users"), "john")
        
        # 2. UPN accounts
        self.assertEqual(normalize_entity("john@domain.com", "users"), "john")
        self.assertEqual(normalize_entity("john@domain.local", "users"), "john")
        
        # 3. AD Machine accounts
        self.assertEqual(normalize_entity("HR-PC-01$", "users"), "hr-pc-01")
        
        # 4. Service accounts
        self.assertEqual(normalize_entity("SYSTEM", "users"), "system")
        self.assertEqual(normalize_entity("NT AUTHORITY\\SYSTEM", "users"), "system")
        self.assertEqual(normalize_entity("Local Service", "users"), "local service")
        self.assertEqual(normalize_entity("NT AUTHORITY\\Local Service", "users"), "local service")
        self.assertEqual(normalize_entity("NETWORK SERVICE", "users"), "network service")

    def test_hostname_normalization(self):
        # Hostname FQDN stripping
        self.assertEqual(normalize_entity("sales-pc-01.domain.local", "hosts"), "sales-pc-01")
        self.assertEqual(normalize_entity("APP-SRV-01.AD.SECURE", "hosts"), "app-srv-01")
        self.assertEqual(normalize_entity("DC-01", "hosts"), "dc-01")

    def test_username_extraction_command_parsing(self):
        # Command parsing lookback check (e.g. net user <arg> should not be user)
        text = "The attacker executed command net user forgottenpassword2 to check account status."
        extracted = extract_security_entities(text)
        self.assertNotIn("forgottenpassword2", extracted["users"])
        
        # Check normal username extraction
        text_normal = "The log indicates user amshul initiated the process."
        extracted_normal = extract_security_entities(text_normal)
        self.assertIn("amshul", extracted_normal["users"])
        
        # Check stop words / verb exclusion
        text_noise = "The user executing the command around the system."
        extracted_noise = extract_security_entities(text_noise)
        self.assertNotIn("executing", extracted_noise["users"])
        self.assertNotIn("around", extracted_noise["users"])
        self.assertNotIn("system", extracted_noise["users"])
        
        # Enforce that "access" is filtered by stop-words check
        text_access = "The user has access to the server."
        extracted_access = extract_security_entities(text_access)
        self.assertNotIn("access", extracted_access["users"])

    def test_unique_candidate_fuzzy_matching(self):
        # If exactly 1 candidate exists, fuzzy match succeeds
        tel_vals_one = {"sales-pc-01"}
        is_supported, match_type = verify_entity_match("sales-pc", "hosts", tel_vals_one)
        self.assertTrue(is_supported)
        self.assertEqual(match_type, "FUZZY")
        
        # If multiple candidates exist, fuzzy match falls back (prevent ambiguity)
        tel_vals_multi = {"sales-pc-01", "sales-pc-02"}
        is_supported, match_type = verify_entity_match("sales-pc", "hosts", tel_vals_multi)
        self.assertFalse(is_supported)
        self.assertEqual(match_type, "NONE")

    def test_weighted_scoring_calculation(self):
        # Reconstruct a controlled input to verify weighted precision formula
        fusion_output = FusionOutput(
            summary="Process svchost.exe executed on host DC-01.",
            mitre_analysis="",
            investigation_steps=["Check DC-01."],
            response_actions=["Isolate host DC-01."],
            findings=[],
            evidence=[
                "Host: DC-01",
                "Process: svchost.exe",
                "Severity: 5"
            ],
            mitre=[],
            missing_evidence=[]
        )
        
        # Claims:
        # 1. Entity: host DC-01 -> SUPPORTED (weight 1.0)
        # 2. Entity: process svchost.exe -> SUPPORTED (weight 1.0)
        # 3. Recommendation: Isolate host DC-01 -> SUPPORTED (weight 0.5)
        # Total S_weighted = 3.5 (DC-01, svchost, svchost.exe, Isolate DC-01)
        # U_weighted = 0.6 (Relationship: svchost.exe executed dc-01 is unsupported)
        # Total denominator = 4.1
        # Expected Score = (3.5 / 4.1) * 100 = 85.3% -> round(85.3) = 85
        result = self.engine.process(fusion_output, severity=5, scenario="EXECUTION")
        self.assertEqual(result.trust_score, 85)

        # Now introduce 1 unsupported Entity claim (IP 10.99.99.99)
        fusion_output_unsupported = FusionOutput(
            summary="Process svchost.exe executed on host DC-01. Source IP is 10.99.99.99.",
            mitre_analysis="",
            investigation_steps=["Check DC-01."],
            response_actions=["Isolate host DC-01."],
            findings=[],
            evidence=[
                "Host: DC-01",
                "Process: svchost.exe",
                "Severity: 5"
            ],
            mitre=[],
            missing_evidence=[]
        )
        # S_weighted = 3.5
        # U_weighted = 0.6 (Relationship) + 1.0 (IP Entity) = 1.6
        # denom = 3.5 + 1.6 = 5.1
        # Expected Score = (3.5 / 5.1) * 100 = 68.6% -> round(68.6) = 69
        result_unsupported = self.engine.process(fusion_output_unsupported, severity=5, scenario="EXECUTION")
        self.assertEqual(result_unsupported.trust_score, 69)

if __name__ == "__main__":
    unittest.main()
