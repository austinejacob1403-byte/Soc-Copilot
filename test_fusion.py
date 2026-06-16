from parser.wazuh_parser import WazuhParser
from engines.alert_prioritization_engine import AlertPrioritizationEngine
from orchestrator.orchestrator import Orchestrator
from fusion.evidence_fusion import EvidenceFusion

parser = WazuhParser()
engine = AlertPrioritizationEngine()
orchestrator = Orchestrator()
fusion = EvidenceFusion()

print("=" * 60)
print("SOC Copilot Started")
print("=" * 60)

for alert in parser.stream():

    priority = engine.process(alert)

    if priority.classification != "COPILOT":
        continue

    orchestrator_output = orchestrator.execute(alert)

    fusion_output = fusion.process(
        alert,
        orchestrator_output
    )

    print("\n================ EVIDENCE FUSION ================")
    print(fusion_output)
    print("=================================================\n")