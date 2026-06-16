from schemas.report_schema import InvestigationOutput


class InvestigationAgent:

    def process(self, alert):

        return InvestigationOutput(

            steps=[

                "Collect related logs",

                "Review parent process",

                "Verify user activity"

            ]

        )