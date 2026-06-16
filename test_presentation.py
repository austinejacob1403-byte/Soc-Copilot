from parser.wazuh_parser import WazuhParser
from engines.alert_prioritization_engine import AlertPrioritizationEngine
from orchestrator.orchestrator import Orchestrator
from fusion.evidence_fusion import EvidenceFusion
from engines.trust_engine import TrustEngine
from presentation.presentation_layer import PresentationLayer

parser = WazuhParser()

priority_engine = AlertPrioritizationEngine()

orchestrator = Orchestrator()

fusion = EvidenceFusion()

trust_engine = TrustEngine()

presentation = PresentationLayer()

ACTIVE_AGENTS = 8

print("=" * 60)
print("SOC Copilot Prototype")
print("=" * 60)

for alert in parser.stream():

    priority = priority_engine.process(alert)

    if priority.classification != "COPILOT":
        continue

    orchestrator_output = orchestrator.execute(alert)

    fusion_output = fusion.process(

        alert,

        orchestrator_output

    )

    trust = trust_engine.process(

        fusion_output

    )

    dashboard = presentation.build_dashboard_model(
        orchestrator_output,
        trust
    )

    print(dashboard)

    print("-" * 60)