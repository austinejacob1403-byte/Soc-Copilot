from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

WAZUH_ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"

# Polling interval (seconds)
POLL_INTERVAL = 0.5 

import os
DEBUG = os.environ.get("DEBUG", "true").lower() in ["true", "1", "yes"]