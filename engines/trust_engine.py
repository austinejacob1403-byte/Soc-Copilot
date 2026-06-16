from schemas.report_schema import TrustAssessment


class TrustEngine:

    def process(self, fusion_output):

        trust = 50
        reasons = []

        # --------------------------------
        # Severity
        # --------------------------------

        severity = 0

        for item in fusion_output.evidence:

            if item.startswith("Severity:"):

                try:
                    severity = int(item.split(":")[1].strip())
                except:
                    severity = 0

                break

        if severity >= 8:

            trust += 20

            reasons.append("High severity alert")

        # --------------------------------
        # MITRE
        # --------------------------------

        if fusion_output.mitre:

            trust += 15

            reasons.append("MITRE mapping available")

        # --------------------------------
        # Command
        # --------------------------------

        command_exists = any(
            item.startswith("Command:")
            for item in fusion_output.evidence
        )

        if command_exists:

            trust += 10

            reasons.append("Command information available")

        # --------------------------------
        # User
        # --------------------------------

        user_exists = any(
            item.startswith("User:")
            for item in fusion_output.evidence
        )

        if user_exists:

            trust += 5

            reasons.append("User identified")

        # --------------------------------
        # Missing evidence penalty
        # --------------------------------

        for item in fusion_output.missing_evidence:

            trust -= 5

            reasons.append(f"Missing evidence: {item}")

        # --------------------------------
        # Clamp score
        # --------------------------------

        trust = max(0, min(100, trust))

        # --------------------------------
        # Risk score
        # --------------------------------

        risk = min(100, severity * 10)

        # --------------------------------
        # Confidence
        # --------------------------------

        if trust >= 80:

            confidence = "High"

        elif trust >= 60:

            confidence = "Medium"

        else:

            confidence = "Low"

        # --------------------------------
        # Evidence strength
        # --------------------------------

        missing = len(fusion_output.missing_evidence)

        if missing == 0:

            evidence_strength = "Strong"

        elif missing <= 2:

            evidence_strength = "Moderate"

        else:

            evidence_strength = "Weak"

        # --------------------------------
        # Return
        # --------------------------------

        return TrustAssessment(

            trust_score=trust,

            risk_score=risk,

            confidence=confidence,

            evidence_strength=evidence_strength,

            reasons=reasons,

            evidence=fusion_output.evidence,

            missing_evidence=fusion_output.missing_evidence

        )