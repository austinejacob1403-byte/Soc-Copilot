from schemas.report_schema import DashboardModel
from utils.wazuh_status import WazuhStatus


class PresentationLayer:

    def build_dashboard_model(
        self,
        orchestrator_output=None,
        trust_assessment=None,
        alert=None,
        priority=None,
        fusion_output=None,
        incident=None
    ):

        # -----------------------------------
        # Fetch Wazuh Status (Instant cached)
        # -----------------------------------

        wazuh_status = WazuhStatus.manager_status()

        active_agents = WazuhStatus.active_agents()

        # -----------------------------------
        # Dynamically evaluate trust for COPILOT
        # -----------------------------------
        if trust_assessment is None and fusion_output is not None:
            from engines.trust_engine import TrustEngine
            trust_engine = TrustEngine()
            
            # If we have an incident, pass LLMTrustInput to TrustEngine.process
            if incident is not None:
                from schemas.report_schema import LLMTrustInput
                llm_input = LLMTrustInput(
                    evidence=incident.representative_evidence,
                    incident_id=incident.incident_id,
                    occurrence_count=incident.occurrence_count,
                    analysis_version=incident.analysis_version,
                    agent_outputs={
                        "summary": orchestrator_output.summary if orchestrator_output else None,
                        "investigation": orchestrator_output.investigation if orchestrator_output else None,
                        "response": orchestrator_output.response if orchestrator_output else None
                    },
                    fusion_output={
                        "summary": fusion_output.summary if fusion_output else None,
                        "mitre": fusion_output.mitre if fusion_output else [],
                        "investigation": fusion_output.investigation_steps if fusion_output else [],
                        "response": fusion_output.response_actions if fusion_output else [],
                        "evidence": fusion_output.evidence if fusion_output else [],
                        "missing_evidence": fusion_output.missing_evidence if fusion_output else []
                    },
                    mitre_enrichment=[]
                )
                trust_assessment = trust_engine.process(llm_input)
            else:
                trust_assessment = trust_engine.process(fusion_output)

        # -----------------------------------
        # Summary & Response Plan
        # -----------------------------------

        summary = orchestrator_output.summary.description if orchestrator_output else None

        response_plan = orchestrator_output.response.actions if orchestrator_output else []

        # -----------------------------------
        # Trust & Confidence details
        # -----------------------------------

        trust_score = None
        confidence = None
        uncertainty = None

        if trust_assessment is not None:
            trust_score = trust_assessment.trust_score
            confidence = trust_assessment.confidence

            if len(trust_assessment.missing_evidence) == 0:
                uncertainty = "No significant missing evidence."
            else:
                uncertainty = (
                    "Confidence could be improved by obtaining: "
                    + ", ".join(
                        trust_assessment.missing_evidence
                    )
                )
        elif incident is not None:
            # Fallback to Alert Trust Engine values if LLM Trust assessment didn't run
            trust_score = incident.alert_trust_score
            confidence = incident.current_status
            uncertainty = f"Alert Trust Reasons: {', '.join(incident.alert_trust_reasons) if incident.alert_trust_reasons else 'No reasons evaluated.'}"

        # -----------------------------------
        # Dashboard Model
        # -----------------------------------

        # Step 4 verification checks:
        p_classification = (priority.classification if priority else "NON_COPILOT")
        if p_classification == "COPILOT" and incident is not None:
            import logging
            pl_logger = logging.getLogger("PresentationLayer")
            if not summary:
                pl_logger.warning("Required field 'summary' is missing in build_dashboard_model. Reason: Orchestrator summary output was None or empty.")
            if not response_plan:
                pl_logger.warning("Required field 'response_plan' is missing in build_dashboard_model. Reason: Orchestrator response output was None or empty.")
            if not trust_assessment:
                pl_logger.warning("Required field 'trust' is missing in build_dashboard_model. Reason: LLM trust engine assessment was None.")

        model_kwargs = {
            "wazuh_status": wazuh_status,
            "active_agents": active_agents,
            "summary": summary,
            "response_plan": response_plan,
            "trust_score": trust_score,
            "confidence": confidence,
            "uncertainty_explanation": uncertainty,
            "trust": trust_assessment
        }

        # Handle incident domain mapping
        if incident is not None:
            alert = alert or incident.representative_evidence.representative_alert
            model_kwargs.update({
                "incident_id": incident.incident_id,
                "occurrence_count": incident.occurrence_count,
                "first_seen": incident.first_seen_str,
                "last_seen": incident.last_seen_str,
                "analysis_version": incident.analysis_version,
                "incident_status": incident.current_status,
                "timeline": incident.timeline
            })

        if alert is not None:
            # Deterministic MITRE list population to replace LLM MitreAgent
            mitre_list = []
            if fusion_output and fusion_output.mitre:
                for tech in fusion_output.mitre:
                    mitre_list.append({"id": tech.id, "name": tech.name, "reason": tech.reason})
            else:
                from utils.mitre_enrichment import mitre_enrichment
                enriched = mitre_enrichment.enrich_alert(alert)
                for tech in enriched:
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
                    mitre_list.append({"id": tech_id, "name": tech_name, "reason": reason})

            # Base priority on incident if present, fallback to priority parameter
            p_classification = (priority.classification if priority else "NON_COPILOT")
            if incident is not None and not priority:
                p_classification = incident.representative_evidence.representative_alert.classification if hasattr(incident.representative_evidence.representative_alert, "classification") else "NON_COPILOT"

            model_kwargs.update({
                "priority": p_classification,
                "title": (orchestrator_output.summary.title if orchestrator_output else None) or alert.description,
                "description": alert.description,
                "severity": alert.severity,
                "timestamp": alert.timestamp,
                "host": alert.host,
                "agent_id": alert.agent_id,
                "agent_ip": alert.agent_ip,
                "manager": alert.manager,
                "user": alert.user,
                "target_user": alert.target_user,
                
                "rule_id": alert.rule,
                "risk_score": trust_assessment.risk_score if trust_assessment else (alert.severity * 10),
                "confidence_percent": trust_score,
                
                "mitre": mitre_list,
                "investigation_plan": orchestrator_output.investigation.steps if orchestrator_output else [],
                "evidence": trust_assessment.evidence if trust_assessment else (incident.representative_evidence.correlated_evidence if incident else []),
                "missing_evidence": trust_assessment.missing_evidence if trust_assessment else [],
                "raw_event": {
                    "Command": alert.command or "Unknown",
                    "Process": alert.process or "Unknown",
                    "Location": alert.location or "Unknown",
                    "Full Log": alert.full_log or "Unknown",
                    **{k: v for k, v in alert.raw.items() if k not in ["command", "process", "location", "full_log"]}
                }
            })

        return DashboardModel(**model_kwargs)