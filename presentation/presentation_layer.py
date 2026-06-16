from schemas.report_schema import DashboardModel
from utils.wazuh_status import WazuhStatus


class PresentationLayer:

    def build_dashboard_model(
        self,
        orchestrator_output,
        trust_assessment,
        alert=None,
        priority=None
    ):

        # -----------------------------------
        # Fetch Wazuh Status
        # -----------------------------------

        wazuh_status = WazuhStatus.manager_status()

        active_agents = WazuhStatus.active_agents()

        # -----------------------------------
        # Summary
        # -----------------------------------

        summary = orchestrator_output.summary.description

        # -----------------------------------
        # Response Plan
        # -----------------------------------

        response_plan = orchestrator_output.response.actions

        # -----------------------------------
        # Trust Information
        # -----------------------------------

        trust_score = trust_assessment.trust_score

        confidence = trust_assessment.confidence

        # -----------------------------------
        # Uncertainty Explanation
        # -----------------------------------

        if len(trust_assessment.missing_evidence) == 0:

            uncertainty = (
                "No significant missing evidence."
            )

        else:

            uncertainty = (
                "Confidence could be improved by obtaining: "
                + ", ".join(
                    trust_assessment.missing_evidence
                )
            )

        # -----------------------------------
        # Dashboard Model
        # -----------------------------------

        model_kwargs = {
            "wazuh_status": wazuh_status,
            "active_agents": active_agents,
            "summary": summary,
            "response_plan": response_plan,
            "trust_score": trust_score,
            "confidence": confidence,
            "uncertainty_explanation": uncertainty
        }

        if alert is not None and priority is not None:
            model_kwargs.update({
                "priority": priority.classification,
                "title": orchestrator_output.summary.title or alert.description,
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
                "risk_score": trust_assessment.risk_score,
                "confidence_percent": trust_score,
                
                "mitre": [
                    {"id": tech.id, "name": tech.name, "reason": tech.reason}
                    for tech in orchestrator_output.mitre
                ],
                "investigation_plan": orchestrator_output.investigation.steps,
                "evidence": trust_assessment.evidence,
                "missing_evidence": trust_assessment.missing_evidence,
                "raw_event": {
                    "Command": alert.command or "Unknown",
                    "Process": alert.process or "Unknown",
                    "Location": alert.location or "Unknown",
                    "Full Log": alert.full_log or "Unknown"
                }
            })

        return DashboardModel(**model_kwargs)