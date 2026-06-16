from schemas.report_schema import EvidenceFusionOutput


class EvidenceFusion:

    def process(self, alert, orchestrator_output):

        evidence = []
        missing_evidence = []

        # -----------------------------
        # Severity
        # -----------------------------
        evidence.append(f"Severity: {alert.severity}")

        # -----------------------------
        # User
        # -----------------------------
        if alert.user:
            evidence.append(f"User: {alert.user}")
        else:
            missing_evidence.append("User")

        # -----------------------------
        # Target User
        # -----------------------------
        if alert.target_user:
            evidence.append(f"Target User: {alert.target_user}")
        else:
            missing_evidence.append("Target User")

        # -----------------------------
        # Command
        # -----------------------------
        if alert.command:
            evidence.append(f"Command: {alert.command}")
        else:
            missing_evidence.append("Command")

        # -----------------------------
        # Process
        # -----------------------------
        if alert.process:
            evidence.append(f"Process: {alert.process}")
        else:
            missing_evidence.append("Process")

        # -----------------------------
        # MITRE Mapping
        # -----------------------------
        if orchestrator_output.mitre:
            evidence.append("MITRE Mapping Available")
        else:
            missing_evidence.append("MITRE Mapping")

        # -----------------------------
        # Agent Information
        # -----------------------------
        if alert.host:
            evidence.append(f"Host: {alert.host}")

        if alert.agent_ip:
            evidence.append(f"Agent IP: {alert.agent_ip}")

        # -----------------------------
        # Rule Information
        # -----------------------------
        evidence.append(f"Rule ID: {alert.rule}")

        # -----------------------------
        # Build Output
        # -----------------------------
        return EvidenceFusionOutput(

            summary=orchestrator_output.summary,

            mitre=orchestrator_output.mitre,

            investigation=orchestrator_output.investigation,

            response=orchestrator_output.response,

            evidence=evidence,

            missing_evidence=missing_evidence

        )