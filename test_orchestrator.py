from parser.wazuh_parser import WazuhParser
from engines.alert_prioritization_engine import AlertPrioritizationEngine
from orchestrator.orchestrator import Orchestrator

parser = WazuhParser()
engine = AlertPrioritizationEngine()
orchestrator = Orchestrator()

print("=" * 60)
print("SOC Copilot Started")
print("=" * 60)

for alert in parser.stream():

    priority = engine.process(alert)

    print(f"\n[{priority.classification}] {alert.description}")

    if priority.classification == "COPILOT":

        output = orchestrator.execute(alert)

        print("\n================ SOC COPILOT =================")

        print("\nSummary")
        print(output.summary)

        print("\nMITRE")
        print(output.mitre)

        print("\nInvestigation")
        print(output.investigation)

        print("\nResponse")
        print(output.response)

        print("\n==============================================")

    print("-" * 60)