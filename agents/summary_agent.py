import logging
from schemas.report_schema import IncidentSummary
from prompts.base.summary_prompt import BASE_SUMMARY_PROMPT
from prompts.scenarios import SCENARIOS_MAP
from utils.llm_client import query_llm

logger = logging.getLogger("SummaryAgent")

class SummaryAgent:

    def build_alert_context(self, alert) -> str:
        return f"""[ALERT FACTS]
- Rule ID: {alert.rule}
- Description: {alert.description}
- Severity: {alert.severity}
- Host: {alert.host}
- Timestamp: {alert.timestamp}
- User: {alert.user or "Unknown"}
- Target User: {alert.target_user or "Unknown"}
- Process: {alert.process or "Unknown"}
- Command: {alert.command or "Unknown"}
- Location: {alert.location or "Unknown"}
- Raw Log Details: {alert.full_log or "Unknown"}
"""

    def build_mitre_context(self, mitre_context) -> str:
        if not mitre_context:
            return "[MITRE CONTEXT]\nNo MITRE ATT&CK technique mappings are available."
        
        lines = ["[MITRE CONTEXT]"]
        for tech in mitre_context:
            tech_id = tech.get("id", "Unknown")
            name = tech.get("name", "Unknown")
            tactics = ", ".join(tech.get("tactics", []))
            desc = tech.get("description", "No description available.")
            lines.append(f"- Technique ID: {tech_id}\n  Name: {name}\n  Tactics: {tactics}\n  Description: {desc}")
        return "\n".join(lines)

    def parse_output(self, text: str):
        normalized = text.replace("\r\n", "\n").strip()
        
        # Check presence of mandatory headers
        for section in ["Incident Summary:", "Security Significance:", "Risk Level:"]:
            if section.lower() not in normalized.lower():
                raise ValueError(f"Missing mandatory section header: {section}")

        lower_norm = normalized.lower()
        idx_sum = lower_norm.find("incident summary:")
        idx_sig = lower_norm.find("security significance:")
        idx_risk = lower_norm.find("risk level:")

        if not (idx_sum <= idx_sig <= idx_risk):
            raise ValueError("Structured section headers are out of order")

        summary = normalized[idx_sum + len("incident summary:"):idx_sig].strip()
        significance = normalized[idx_sig + len("security significance:"):idx_risk].strip()
        risk_level_str = normalized[idx_risk + len("risk level:"):].strip()

        # Validate Risk Level values
        risk_level = None
        for level in ["Low", "Medium", "High"]:
            if level.lower() in risk_level_str.lower():
                risk_level = level
                break

        if not risk_level:
            raise ValueError(f"Invalid or missing Risk Level: {risk_level_str}")

        return summary, significance, risk_level

    def process_fallback(self, incident: dict) -> IncidentSummary:
        alert = incident["alert"]
        title = f"{incident['scenario']} Incident Alert"
        description = f"Security alert '{alert.description}' was triggered on host '{alert.host}'."
        if alert.user:
            description += f" The activity was initiated by user '{alert.user}'."
        if alert.process and alert.process != "Unknown":
            description += f" Running process: {alert.process}."

        severity_assessment = "Risk Level: "
        if alert.severity >= 8:
            severity_assessment += "High - High priority threat indicating potential compromise."
        elif alert.severity >= 5:
            severity_assessment += "Medium - Medium priority warning signaling suspicious operations."
        else:
            severity_assessment += "Low - Low priority event for monitoring."

        return IncidentSummary(
            title=title,
            description=description,
            severity_assessment=severity_assessment
        )

    def process(self, incident: dict) -> IncidentSummary:
        alert = incident["alert"]
        scenario = incident["scenario"]
        mitre_context = incident.get("summary_mitre", incident.get("mitre_context", []))

        # 1. Resolve Scenario Context Block
        scenario_context = SCENARIOS_MAP.get(scenario, "")
        
        # 2. Build Alert Facts & MITRE Context
        alert_context = self.build_alert_context(alert)
        mitre_ctx_block = self.build_mitre_context(mitre_context)

        # 3. Assemble modular prompt
        final_prompt = (
            BASE_SUMMARY_PROMPT + "\n" +
            scenario_context + "\n" +
            alert_context + "\n" +
            mitre_ctx_block
        )

        try:
            logger.info(f"Querying Ollama for SummaryAgent in scenario: {scenario}")
            llm_response = query_llm(final_prompt)
            from app.config import DEBUG
            if DEBUG:
                print("========== SUMMARY AGENT ==========", flush=True)
                print(llm_response, flush=True)
                print("===================================", flush=True)
            summary, significance, risk_level = self.parse_output(llm_response)
            
            # Formulate title & description
            title = f"{scenario} Incident Alert"
            description = summary
            severity_assessment = f"Risk Level: {risk_level} - {significance}"
            
            return IncidentSummary(
                title=title,
                description=description,
                severity_assessment=severity_assessment
            )
        except Exception as e:
            logger.warning(f"SummaryAgent LLM query or parsing failed. Falling back. Error: {e}")
            return self.process_fallback(incident)