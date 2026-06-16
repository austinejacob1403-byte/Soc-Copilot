from schemas.report_schema import AlertObject, PrioritizationResult


class AlertPrioritizationEngine:

    def process(self, alert: AlertObject) -> PrioritizationResult:

        score = 0

        # Severity scoring
        if alert.severity <= 3:
            score += 10

        elif alert.severity <= 6:
            score += 30

        elif alert.severity <= 9:
            score += 60

        else:
            score += 80

        # MITRE information available
        if alert.mitre:
            score += 10

        # Command available
        if alert.command:
            score += 10

        score = min(score, 100)

        if score <= 60:
            classification = "NON_COPILOT"

        else:
            classification = "COPILOT"

        return PrioritizationResult(
            suspicion_score=score,
            classification=classification
        )