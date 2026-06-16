from parser.wazuh_parser import WazuhParser

parser = WazuhParser()

print("=" * 60)
print("Waiting for NEW Wazuh alerts...")
print("=" * 60)

for alert in parser.stream():

    print(alert)

    print("-" * 60)