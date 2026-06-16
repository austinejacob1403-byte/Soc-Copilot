from schemas.report_schema import IncidentSummary


class SummaryAgent:

    def process(self, alert):

        return IncidentSummary(
            title=alert.description,
            description=alert.full_log or alert.description,
            severity_assessment=f"Severity {alert.severity}"
        )