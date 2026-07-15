from .authentication import SCENARIO_CONTEXT as authentication
from .privilege_escalation import SCENARIO_CONTEXT as privilege_escalation
from .persistence import SCENARIO_CONTEXT as persistence
from .execution import SCENARIO_CONTEXT as execution
from .defense_evasion import SCENARIO_CONTEXT as defense_evasion
from .discovery import SCENARIO_CONTEXT as discovery
from .lateral_movement import SCENARIO_CONTEXT as lateral_movement
from .malware import SCENARIO_CONTEXT as malware
from .ransomware import SCENARIO_CONTEXT as ransomware
from .data_exfiltration import SCENARIO_CONTEXT as data_exfiltration

SCENARIOS_MAP = {
    "AUTHENTICATION": authentication,
    "PRIVILEGE_ESCALATION": privilege_escalation,
    "PERSISTENCE": persistence,
    "EXECUTION": execution,
    "DEFENSE_EVASION": defense_evasion,
    "DISCOVERY": discovery,
    "LATERAL_MOVEMENT": lateral_movement,
    "MALWARE": malware,
    "RANSOMWARE": ransomware,
    "DATA_EXFILTRATION": data_exfiltration,
}
