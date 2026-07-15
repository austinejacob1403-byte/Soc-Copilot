import logging
import re
from schemas.report_schema import InvestigationOutput
from prompts.base.investigation_prompt import BASE_INVESTIGATION_PROMPT
from prompts.scenarios import SCENARIOS_MAP
from utils.llm_client import query_llm

logger = logging.getLogger("InvestigationAgent")

class InvestigationAgent:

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
"""

    def build_mitre_context(self, mitre_context) -> str:
        if not mitre_context:
            return "[MITRE CONTEXT]\nNo MITRE ATT&CK technique mappings are available."
        
        lines = ["[MITRE CONTEXT]"]
        for tech in mitre_context:
            tech_id = tech.get("id", "Unknown")
            name = tech.get("name", "Unknown")
            
            # Support both new format and old format for backward compatibility
            det_guidance = tech.get("detection_guidance")
            if det_guidance is None:
                det_str = tech.get("detection", "No detection guidance available.")
                if isinstance(det_str, str) and det_str:
                    det_guidance = [line.strip() for line in det_str.split("\n") if line.strip()]
                else:
                    det_guidance = ["No detection guidance available."]
            
            # Apply explicit capping constraint
            det_guidance = det_guidance[:3]
            
            det_str = "\n".join(f"  - {dg}" for dg in det_guidance) if det_guidance else "  - No detection guidance available."
            lines.append(f"- Technique ID: {tech_id}\n  Name: {name}\n  Detection Guidance:\n{det_str}")
        return "\n".join(lines)

    def parse_output(self, text: str):
        normalized = text.replace("\r\n", "\n").strip()
        
        # Check presence of mandatory headers
        for section in ["Investigation Steps:", "Evidence to Review:"]:
            if section.lower() not in normalized.lower():
                raise ValueError(f"Missing mandatory section header: {section}")

        lower_norm = normalized.lower()
        idx_steps = lower_norm.find("investigation steps:")
        idx_ev = lower_norm.find("evidence to review:")

        if not (idx_steps <= idx_ev):
            raise ValueError("Structured section headers are out of order")

        steps_block = normalized[idx_steps + len("investigation steps:"):idx_ev].strip()
        evidence = normalized[idx_ev + len("evidence to review:"):].strip()

        # Extract list items
        steps = []
        for line in steps_block.split("\n"):
            line = line.strip()
            if not line:
                continue
            # Match formats like: "1. Step", "2) Step", "- Step"
            match = re.match(r'^\d+[\.\)\-]\s*(.*)$', line)
            if match:
                steps.append(match.group(1).strip())
            else:
                # If there's no numbered prefix but it's a non-empty line under steps block, keep it
                # Strip leading dashes or bullets if any
                line_clean = re.sub(r'^[\-\*\•]\s*', '', line).strip()
                if line_clean:
                    steps.append(line_clean)

        if not steps:
            raise ValueError("No investigation steps were parsed from the steps block")

        return steps, evidence

    def process_fallback(self, incident: dict) -> InvestigationOutput:
        alert = incident["alert"]
        mitre_context = incident.get("mitre_context", [])
        steps = [
            f"Collect and analyze security logs from host '{alert.host}' surrounding the alert event time.",
            "Inspect the execution path, parent process command line, and any spawned child processes.",
            f"Review network telemetry for host '{alert.host}' to check for anomalous connections or data transfer."
        ]
        if alert.user:
            steps.append(f"Verify active sessions, authentication history, and privilege levels for user '{alert.user}'.")
        
        detection_parts = []
        for tech in mitre_context:
            tech_name = tech.get("name", "Unknown Technique")
            tech_id = tech.get("id", "Unknown ID")
            detection_text = tech.get("detection", "")
            if detection_text:
                det_snippet = detection_text.split(".")[0] + "." if "." in detection_text else detection_text
                detection_parts.append(f"{tech_name} ({tech_id}): {det_snippet}")
                
        evidence_str = " | ".join(detection_parts) if detection_parts else "Review rule triggers and host connection telemetry."
        steps.append(f"Evidence to Review: {evidence_str}")
        
        return InvestigationOutput(steps=steps)

    def process(self, incident: dict) -> InvestigationOutput:
        alert = incident["alert"]
        scenario = incident["scenario"]
        mitre_context = incident.get("investigation_mitre", incident.get("mitre_context", []))

        scenario_context = SCENARIOS_MAP.get(scenario, "")
        alert_context = self.build_alert_context(alert)
        mitre_ctx_block = self.build_mitre_context(mitre_context)

        final_prompt = (
            BASE_INVESTIGATION_PROMPT + "\n" +
            scenario_context + "\n" +
            alert_context + "\n" +
            mitre_ctx_block
        )

        try:
            logger.info(f"Querying Ollama for InvestigationAgent in scenario: {scenario}")
            llm_response = query_llm(final_prompt)
            from app.config import DEBUG
            if DEBUG:
                print("========== INVESTIGATION AGENT ==========", flush=True)
                print(llm_response, flush=True)
                print("=========================================", flush=True)
            steps, evidence = self.parse_output(llm_response)
            
            # Formulate output structure
            final_steps = list(steps)
            final_steps.append(f"Evidence to Review: {evidence}")
            
            return InvestigationOutput(steps=final_steps)
        except Exception as e:
            logger.warning(f"InvestigationAgent LLM query or parsing failed. Falling back. Error: {e}")
            return self.process_fallback(incident)