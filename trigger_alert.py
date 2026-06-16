import json
import time
import sys

alert = {
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S.000+0000", time.gmtime()),
    "rule": {
        "level": int(sys.argv[2]) if len(sys.argv) > 2 else 3,
        "description": f"Simulated Wazuh Alert: {sys.argv[1] if len(sys.argv) > 1 else 'Activity Detected'}",
        "id": "5402"
    },
    "agent": {
        "id": "001",
        "name": "TEST_AGENT"
    },
    "manager": {
        "name": "TEST_MANAGER"
    },
    "data": {},
    "location": "test",
    "full_log": f"Log payload generated at epoch {time.time()}"
}

with open("/var/ossec/logs/alerts/alerts.json", "a") as f:
    f.write(json.dumps(alert) + "\n")

print(f"Triggered alert: {alert['rule']['description']} (Level: {alert['rule']['level']})")
