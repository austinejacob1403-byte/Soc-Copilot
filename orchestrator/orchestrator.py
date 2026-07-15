import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from agents.summary_agent import SummaryAgent
from agents.investigation_agent import InvestigationAgent
from agents.response_agent import ResponseAgent
from schemas.report_schema import OrchestratorOutput, IncidentSummary, InvestigationOutput, ResponseOutput
from utils.mitre_enrichment import mitre_enrichment

logger = logging.getLogger("Orchestrator")

class Orchestrator:

    def __init__(self):
        self.summary_agent = SummaryAgent()
        self.investigation_agent = InvestigationAgent()
        self.response_agent = ResponseAgent()

    def classify_scenario(self, alert, mitre_context) -> str:
        desc = (alert.description or "").lower()
        cmd = (alert.command or "").lower()
        proc = (alert.process or "").lower()
        
        # Extract rule groups
        rule_groups = alert.raw.get("rule", {}).get("groups", []) if alert.raw else []
        groups = [g.lower() for g in rule_groups]
        
        # Extract MITRE tactics from alert.mitre and mitre_context
        tactics = set()
        if alert.mitre:
            t_list = alert.mitre.get("tactic", [])
            if isinstance(t_list, list):
                for t in t_list:
                    tactics.add(str(t).lower())
            elif isinstance(t_list, str):
                tactics.add(t_list.lower())
        
        tech_list = mitre_context.get("mitre_context", []) if isinstance(mitre_context, dict) else (mitre_context or [])
        for tech in tech_list:
            for t in tech.get("tactics", []):
                tactics.add(str(t).lower())
                
        # 1. RANSOMWARE
        if any(w in desc or w in cmd or w in proc for w in ["ransomware", "encrypt", "ransom note", "vssadmin", "shadow copy", "shadowcopy"]):
            return "RANSOMWARE"
        if "impact" in tactics:
            return "RANSOMWARE"
            
        # 2. DATA_EXFILTRATION
        if any(w in desc or w in cmd or w in proc for w in ["exfiltration", "data staging", "outbound transfer", "large transfer", "cloud upload", "data transfer"]):
            return "DATA_EXFILTRATION"
        if "exfiltration" in tactics:
            return "DATA_EXFILTRATION"
            
        # 3. LATERAL_MOVEMENT
        if any(w in desc or w in cmd or w in proc for w in ["lateral movement", "remote desktop", "rdp", "psexec", "smb", "remote command", "ssh connection"]):
            return "LATERAL_MOVEMENT"
        if "lateral-movement" in tactics or "lateral movement" in tactics:
            return "LATERAL_MOVEMENT"
            
        # 4. DEFENSE_EVASION
        if any(w in desc or w in cmd or w in proc for w in ["log clearing", "log deletion", "event log delete", "tampering", "av disable", "antivirus disable", "obfuscation", "indicator removal"]):
            return "DEFENSE_EVASION"
        if "defense-evasion" in tactics or "defense evasion" in tactics:
            return "DEFENSE_EVASION"
            
        # 5. PRIVILEGE_ESCALATION
        if any(w in desc or w in cmd or w in proc for w in ["sudo", "privilege elevation", "root access", "admin group", "unauthorized privilege"]):
            return "PRIVILEGE_ESCALATION"
        if "privilege-escalation" in tactics or "privilege escalation" in tactics:
            return "PRIVILEGE_ESCALATION"
            
        # 6. PERSISTENCE
        if any(w in desc or w in cmd or w in proc for w in ["startup persistence", "scheduled task", "new service", "registry run key", "backdoor persistence", "cron job", "startup entry"]):
            return "PERSISTENCE"
        if "persistence" in tactics:
            return "PERSISTENCE"
            
        # 7. AUTHENTICATION
        if any(w in desc or w in cmd or w in proc for w in ["failed login", "ssh login", "brute force", "password spraying", "account lockout", "mfa anomaly", "suspicious login", "authentication"]):
            return "AUTHENTICATION"
        if any(w in g for g in groups for w in ["authentication", "login", "invalid_login", "auth"]):
            return "AUTHENTICATION"
        if "credential-access" in tactics or "credential access" in tactics:
            return "AUTHENTICATION"
            
        # 8. DISCOVERY
        if any(w in desc or w in cmd or w in proc for w in ["user enumeration", "host enumeration", "network enumeration", "environment discovery", "asset discovery", "whoami", "net user", "ipconfig", "arp"]):
            return "DISCOVERY"
        if "discovery" in tactics:
            return "DISCOVERY"
            
        # 9. MALWARE
        if any(w in desc or w in cmd or w in proc for w in ["trojan", "backdoor", "coin miner", "coinminer", "malicious binary", "malware", "virus", "suspicious executable"]):
            return "MALWARE"
        if any(w in g for g in groups for w in ["malware", "virus"]):
            return "MALWARE"
            
        # 10. EXECUTION
        if any(w in desc or w in cmd or w in proc for w in ["powershell", "script execution", "bash command", "encoded command", "suspicious process", "command execution"]):
            return "EXECUTION"
        if "execution" in tactics:
            return "EXECUTION"
            
        # Defaults based on context
        if cmd or proc:
            return "EXECUTION"
        if any(w in desc for w in ["failed", "login", "access", "denied"]):
            return "AUTHENTICATION"
            
        return "EXECUTION"

    def execute(self, alert) -> OrchestratorOutput:
        # 1. Query local MITRE knowledge base exactly once
        mitre_context = mitre_enrichment.enrich_alert(alert)
        
        # Ensure mitre_context is transformed to dictionary view format (handles list-based mocks/legacy calls)
        if not isinstance(mitre_context, dict):
            mitre_context_dict = mitre_enrichment.transform_to_views(mitre_context)
        else:
            mitre_context_dict = mitre_context

        # 2. Scenario Classification
        scenario = self.classify_scenario(alert, mitre_context)
        logger.info(f"Alert classified as scenario: {scenario}")

        # 3. Standardized incident context dictionary
        incident = {
            "alert": alert,
            "scenario": scenario,
            "mitre_context": mitre_context,
            "summary_mitre": mitre_context_dict["summary_context"],
            "investigation_mitre": mitre_context_dict["investigation_context"],
            "response_mitre": mitre_context_dict["response_context"],
            "metadata": {}
        }

        # 4. Sequential Agent Execution (avoids Ollama request queueing timeouts)
        summary_result = None
        investigation_result = None
        response_result = None

        # Summary Agent
        from app.config import DEBUG
        try:
            if DEBUG:
                print("--> Entering Summary Agent", flush=True)
            summary_result = self.summary_agent.process(incident)
            if DEBUG:
                print("<-- Exiting Summary Agent", flush=True)
        except Exception as e:
            if DEBUG:
                print("<-- Exiting Summary Agent (Error)", flush=True)
            logger.error(f"Agent 'summary' failed during execution: {e}", exc_info=True)
            summary_result = IncidentSummary(
                title=alert.description,
                description=f"Error running summary agent. Security alert details: {alert.description}.",
                severity_assessment="Risk Level: Medium - Failed to process summary agent."
            )

        # Investigation Agent
        try:
            if DEBUG:
                print("--> Entering Investigation Agent", flush=True)
            investigation_result = self.investigation_agent.process(incident)
            if DEBUG:
                print("<-- Exiting Investigation Agent", flush=True)
        except Exception as e:
            if DEBUG:
                print("<-- Exiting Investigation Agent (Error)", flush=True)
            logger.error(f"Agent 'investigation' failed during execution: {e}", exc_info=True)
            investigation_result = InvestigationOutput(
                steps=["Collect and analyze security logs from host.", "Verify integrity of systems involved."]
            )

        # Response Agent
        try:
            if DEBUG:
                print("--> Entering Response Agent", flush=True)
            response_result = self.response_agent.process(incident)
            if DEBUG:
                print("<-- Exiting Response Agent", flush=True)
        except Exception as e:
            if DEBUG:
                print("<-- Exiting Response Agent (Error)", flush=True)
            logger.error(f"Agent 'response' failed during execution: {e}", exc_info=True)
            response_result = ResponseOutput(
                actions=["Isolate host and perform investigation.", "Rotate credentials if compromised."]
            )

        # Final sanity check: if any result is still None due to unforeseen reasons, apply fallback
        if summary_result is None:
            summary_result = IncidentSummary(title=alert.description, description="Incident summary unavailable.", severity_assessment="Risk Level: Low")
        if investigation_result is None:
            investigation_result = InvestigationOutput(steps=["Review security alerts and host configuration."])
        if response_result is None:
            response_result = ResponseOutput(actions=["Assess host state and monitor logs."])

        return OrchestratorOutput(
            summary=summary_result,
            investigation=investigation_result,
            response=response_result
        )