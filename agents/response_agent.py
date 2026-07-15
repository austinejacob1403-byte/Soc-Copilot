import logging
import re
from schemas.report_schema import ResponseOutput
from prompts.base.response_prompt import BASE_RESPONSE_PROMPT
from prompts.scenarios import SCENARIOS_MAP
from utils.llm_client import query_llm

logger = logging.getLogger("ResponseAgent")

class ResponseAgent:

    def build_alert_context(self, alert) -> str:
        lines = ["[ALERT FACTS]"]
        lines.append(f"- Severity: {alert.severity}")
        lines.append(f"- Host: {alert.host}")
        if alert.user:
            lines.append(f"- User: {alert.user}")
        if alert.process:
            lines.append(f"- Process: {alert.process}")
        if alert.command:
            lines.append(f"- Command: {alert.command}")
        return "\n".join(lines)

    def _get_concise_sentence(self, desc: str) -> str:
        parts = desc.split(".")
        first_sentence = parts[0].strip() if parts else ""
        if not first_sentence:
            return "No details available."
        words = first_sentence.split()
        if len(words) > 25:
            first_sentence = " ".join(words[:25])
        if not first_sentence.endswith("."):
            first_sentence += "."
        return first_sentence

    def build_mitre_context(self, mitre_context) -> str:
        if not mitre_context:
            return "[MITRE CONTEXT]\nNo MITRE ATT&CK technique mappings are available."
        
        lines = ["[MITRE CONTEXT]"]
        for tech in mitre_context:
            tech_id = tech.get("id", "Unknown")
            name = tech.get("name", "Unknown")
            
            # Support both new format and old format for backward compatibility
            mitigations = tech.get("mitigations", [])
            formatted_mitigations = []
            for m in mitigations:
                if isinstance(m, dict):
                    m_name = m.get("name", "Unknown Mitigation")
                    m_desc = m.get("description", "")
                    summary = self._get_concise_sentence(m_desc)
                    formatted_mitigations.append(f"{m_name} — {summary}")
                elif isinstance(m, str):
                    parts = m.split(":", 1)
                    m_name = parts[0].strip()
                    m_desc = parts[1].strip() if len(parts) > 1 else ""
                    summary = self._get_concise_sentence(m_desc)
                    formatted_mitigations.append(f"{m_name} — {summary}")
            
            # Apply explicit capping constraint
            formatted_mitigations = formatted_mitigations[:3]
            
            mit_str = "\n".join(f"  - {fm}" for fm in formatted_mitigations) if formatted_mitigations else "  - No mitigation recommendations available."
            lines.append(f"- Technique ID: {tech_id}\n  Name: {name}\n  Mitigations:\n{mit_str}")
        return "\n".join(lines)

    def parse_output(self, text: str):
        normalized = text.replace("\r\n", "\n").strip()
        
        # Check presence of mandatory headers
        for section in ["Response Actions:", "Containment Priority:"]:
            if section.lower() not in normalized.lower():
                raise ValueError(f"Missing mandatory section header: {section}")

        lower_norm = normalized.lower()
        idx_act = lower_norm.find("response actions:")
        idx_pri = lower_norm.find("containment priority:")

        if not (idx_act <= idx_pri):
            raise ValueError("Structured section headers are out of order")

        actions_block = normalized[idx_act + len("response actions:"):idx_pri].strip()
        priority_str = normalized[idx_pri + len("containment priority:"):].strip()

        # Extract list items
        actions = []
        for line in actions_block.split("\n"):
            line = line.strip()
            if not line:
                continue
            match = re.match(r'^\d+[\.\)\-]\s*(.*)$', line)
            if match:
                actions.append(match.group(1).strip())
            else:
                line_clean = re.sub(r'^[\-\*\•]\s*', '', line).strip()
                if line_clean:
                    actions.append(line_clean)

        if not actions:
            raise ValueError("No response actions were parsed from the actions block")

        # Validate Containment Priority values
        priority = None
        for p in ["Low", "Medium", "High"]:
            if p.lower() in priority_str.lower():
                priority = p
                break

        if not priority:
            raise ValueError(f"Invalid or missing Containment Priority: {priority_str}")

        return actions, priority

    def process_fallback(self, incident: dict) -> ResponseOutput:
        alert = incident["alert"]
        mitre_context = incident.get("mitre_context", [])
        actions = [
            f"Isolate host '{alert.host}' from the network to prevent lateral movement.",
            f"Terminate any active processes and credentials associated with the alert activity on host '{alert.host}'.",
            "Monitor authentication logs and inspect integrity of systems/accounts involved."
        ]
        
        mit_parts = []
        for tech in mitre_context:
            tech_name = tech.get("name", "Unknown Technique")
            tech_id = tech.get("id", "Unknown ID")
            mitigations = tech.get("mitigations", [])
            for mit in mitigations:
                mit_name = mit.get("name", "Unknown Mitigation")
                mit_desc = mit.get("description", "")
                if mit_desc:
                    mit_snippet = mit_desc.split(".")[0] + "." if "." in mit_desc else mit_desc
                    mit_parts.append(f"{mit_name}: {mit_snippet}")
                    
        if mit_parts:
            for mp in mit_parts[:3]:
                actions.append(f"Remediation recommendation: {mp}")
                
        actions.append("Verify host integrity, rotate credentials if compromised, and restore network access once host is declared clean.")
        
        p = "Low"
        if alert.severity >= 8:
            p = "High"
        elif alert.severity >= 5:
            p = "Medium"
        actions.append(f"Containment Priority: {p}")
        
        return ResponseOutput(actions=actions)

    def process(self, incident: dict) -> ResponseOutput:
        alert = incident["alert"]
        scenario = incident["scenario"]
        mitre_context = incident.get("response_mitre", incident.get("mitre_context", []))

        scenario_context = SCENARIOS_MAP.get(scenario, "")
        alert_context = self.build_alert_context(alert)
        mitre_ctx_block = self.build_mitre_context(mitre_context)

        final_prompt = (
            BASE_RESPONSE_PROMPT + "\n" +
            scenario_context + "\n" +
            alert_context + "\n" +
            mitre_ctx_block
        )

        try:
            logger.info(f"Querying Ollama for ResponseAgent in scenario: {scenario}")
            llm_response = query_llm(final_prompt)
            from app.config import DEBUG
            if DEBUG:
                print("========== RESPONSE AGENT ==========", flush=True)
                print(llm_response, flush=True)
                print("====================================", flush=True)
            actions, priority = self.parse_output(llm_response)
            
            # Formulate output structure
            final_actions = list(actions)
            final_actions.append(f"Containment Priority: {priority}")
            
            return ResponseOutput(actions=final_actions)
        except Exception as e:
            logger.warning(f"ResponseAgent LLM query or parsing failed. Falling back. Error: {e}")
            return self.process_fallback(incident)