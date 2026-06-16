from agents.summary_agent import SummaryAgent
from agents.mitre_agent import MitreAgent
from agents.investigation_agent import InvestigationAgent
from agents.response_agent import ResponseAgent

from schemas.report_schema import OrchestratorOutput


class Orchestrator:

    def __init__(self):

        self.summary_agent = SummaryAgent()

        self.mitre_agent = MitreAgent()

        self.investigation_agent = InvestigationAgent()

        self.response_agent = ResponseAgent()

    def execute(self, alert):

        return OrchestratorOutput(

            summary=self.summary_agent.process(alert),

            mitre=self.mitre_agent.process(alert),

            investigation=self.investigation_agent.process(alert),

            response=self.response_agent.process(alert)

        )