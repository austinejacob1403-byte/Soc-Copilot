from utils.wazuh_api import WazuhAPI

print()

print("Manager :", WazuhAPI.get_manager_status())

print()

print("Agents :", WazuhAPI.get_active_agents())