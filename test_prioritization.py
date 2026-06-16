from parser.wazuh_parser import WazuhParser
from engines.alert_prioritization_engine import AlertPrioritizationEngine

parser = WazuhParser()
engine = AlertPrioritizationEngine()

print("=" * 60)
print("Waiting for alerts...")
print("=" * 60)

for alert in parser.stream():

    result = engine.process(alert)

    print(alert.description)
    print(result)

    print("-" * 60)