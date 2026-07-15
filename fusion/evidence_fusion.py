import string
from typing import List, Dict, Any
from difflib import SequenceMatcher

from schemas.fusion_schema import FusionOutput

def normalize_text(text: str) -> str:
    # Convert to lowercase
    text = text.lower()
    # Remove punctuation
    text = text.translate(str.maketrans("", "", string.punctuation))
    # Remove extra whitespace
    text = " ".join(text.split())
    return text

def deduplicate_exact(items: List[str]) -> List[str]:
    # Exact-match case-insensitive and whitespace normalized deduplication, preserving original order and text case
    seen = set()
    unique_items = []
    for item in items:
        norm = normalize_text(item)
        if not norm:
            continue
        if norm not in seen:
            seen.add(norm)
            unique_items.append(item)
    return unique_items

def deduplicate_similarity(items: List[str], threshold: float = 0.65) -> List[str]:
    # Dedup exact first
    unique_items = deduplicate_exact(items)
    
    # Similarity comparison
    final_items = []
    for item in unique_items:
        norm_item = normalize_text(item)
        is_similar = False
        for kept_item in final_items:
            norm_kept = normalize_text(kept_item)
            ratio = SequenceMatcher(None, norm_item, norm_kept).ratio()
            if ratio >= threshold:
                is_similar = True
                break
        if not is_similar:
            final_items.append(item)
    return final_items

class EvidenceFusion:

    def process(self, alert, orchestrator_output) -> FusionOutput:
        # Resolve mitre_context from alert using local enrichment
        from utils.mitre_enrichment import mitre_enrichment
        mitre_context = mitre_enrichment.enrich_alert(alert)
        
        mitre_techniques = []
        for tech in mitre_context:
            tech_id = tech.get("id", "Unknown")
            tech_name = tech.get("name", "Unknown Technique")
            tactics = [t.replace("-", " ").title() for t in tech.get("tactics", [])]
            tactic_str = ", ".join(tactics) if tactics else "Unknown Tactic"
            platforms_list = tech.get("platforms", [])
            platforms_str = ", ".join(platforms_list) if platforms_list else "Unknown Platforms"
            desc = tech.get("description", "")
            desc_snippet = desc.split("\n")[0] if desc else "No technique description available."
            
            reason = (
                f"Technique Analysis: {tech_name} ({tech_id}) maps to platforms ({platforms_str}).\n\n"
                f"Tactic: {tactic_str} | Tactic Analysis: Categorized under tactic '{tactic_str}'.\n\n"
                f"Security Relevance: Adversary Objective: {desc_snippet}"
            )
            
            from schemas.report_schema import MitreTechnique
            mitre_techniques.append(
                MitreTechnique(
                    id=tech_id,
                    name=tech_name,
                    reason=reason
                )
            )

        # 1. Extract Evidence (Factual only, never conclusions)
        evidence = []
        
        if alert.severity is not None:
            evidence.append(f"Severity: {alert.severity}")
        if alert.rule:
            evidence.append(f"Rule ID: {alert.rule}")
        if alert.description:
            evidence.append(f"Rule Description: {alert.description}")
        if alert.host:
            evidence.append(f"Host: {alert.host}")
        if alert.agent_ip:
            evidence.append(f"Agent IP: {alert.agent_ip}")
        if alert.agent_id:
            evidence.append(f"Agent ID: {alert.agent_id}")
        if alert.user:
            evidence.append(f"Source User: {alert.user}")
        if alert.target_user:
            evidence.append(f"Target User: {alert.target_user}")
        if alert.process:
            evidence.append(f"Process: {alert.process}")
        if alert.command:
            evidence.append(f"Command: {alert.command}")
        if alert.location:
            evidence.append(f"Location: {alert.location}")
        if alert.full_log:
            log_line = alert.full_log.strip()
            if log_line:
                evidence.append(f"Log: {log_line}")
                
        # Technique ID is also factual evidence
        if mitre_techniques:
            for tech in mitre_techniques:
                evidence.append(f"Technique: {tech.id}")

        # 2. Extract Findings (Assembled from agent outputs, never invented)
        findings = []
        
        if orchestrator_output.summary:
            if orchestrator_output.summary.title:
                findings.append(orchestrator_output.summary.title)
            if orchestrator_output.summary.description:
                for line in orchestrator_output.summary.description.split("\n"):
                    line_clean = line.strip()
                    if line_clean:
                        findings.append(line_clean)

        if mitre_techniques:
            for tech in mitre_techniques:
                findings.append(f"Mapped to ATT&CK {tech.id}")
                findings.append(f"ATT&CK Technique identified: {tech.name}")
                if tech.reason:
                    for line in tech.reason.split("\n"):
                        line_clean = line.strip()
                        if line_clean:
                            # Skip simple headers and the Tactic: parsing line
                            if not line_clean.endswith(":") and "Tactic:" not in line_clean:
                                findings.append(line_clean)

        # 3. Deduplicate
        deduplicated_evidence = deduplicate_exact(evidence)
        deduplicated_findings = deduplicate_similarity(findings, threshold=0.65)

        # 4. Generate mitre_analysis string
        if mitre_techniques:
            mitre_analysis = "; ".join(f"{tech.id} {tech.name}" for tech in mitre_techniques)
        else:
            mitre_analysis = "No MITRE mapping available."

        # 5. Extract missing_evidence for backward compatibility
        missing_evidence = []
        if not alert.user:
            missing_evidence.append("User")
        if not alert.target_user:
            missing_evidence.append("Target User")
        if not alert.command:
            missing_evidence.append("Command")
        if not alert.process:
            missing_evidence.append("Process")
        if not mitre_techniques:
            missing_evidence.append("MITRE Mapping")

        # 6. Build and return FusionOutput
        return FusionOutput(
            summary=orchestrator_output.summary.description if orchestrator_output.summary else "No summary available.",
            mitre_analysis=mitre_analysis,
            investigation_steps=orchestrator_output.investigation.steps if orchestrator_output.investigation else [],
            response_actions=orchestrator_output.response.actions if orchestrator_output.response else [],
            findings=deduplicated_findings,
            evidence=deduplicated_evidence,
            # Backward compatibility fields
            mitre=mitre_techniques,
            missing_evidence=missing_evidence
        )