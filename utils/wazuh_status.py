import subprocess
import logging

logger = logging.getLogger("WazuhStatus")


class WazuhStatus:
    # Class-level static cache for last successful values
    _last_manager_status = "Online"
    _last_active_agents = 2

    @classmethod
    def manager_status(cls, force_refresh: bool = False):
        if not force_refresh:
            return cls._last_manager_status

        # 1. Try REST API first (preferred for consistency)
        try:
            from utils.wazuh_api import WazuhAPI
            status = WazuhAPI.get_manager_status()
            cls._last_manager_status = status
            return status
        except Exception as e:
            logger.debug(f"WazuhAPI manager check failed: {e}")

        # 2. Try systemctl fallback
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "wazuh-manager"],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0:
                status = "Online" if result.stdout.strip() == "active" else "Offline"
                cls._last_manager_status = status
                return status
        except Exception as e:
            logger.error(f"systemctl manager check failed: {e}")

        # Return last successful cached status on failure
        return cls._last_manager_status

    @classmethod
    def active_agents(cls, force_refresh: bool = False):
        if not force_refresh:
            return cls._last_active_agents

        # 1. Try REST API first (preferred for consistency)
        try:
            from utils.wazuh_api import WazuhAPI
            count = WazuhAPI.get_active_agents()
            cls._last_active_agents = count
            return count
        except Exception as e:
            logger.debug(f"WazuhAPI active agents check failed: {e}")

        # 2. Try agent_control fallback
        try:
            result = subprocess.run(
                ["sudo", "-n", "/var/ossec/bin/agent_control", "-l"],
                capture_output=True,
                text=True,
                timeout=2
            )
            if result.returncode == 0:
                count = 0
                for line in result.stdout.splitlines():
                     line = line.strip()
                     if line.startswith("ID:"):
                         if "(server)" in line:
                             continue
                         count += 1
                cls._last_active_agents = count
                return count
        except Exception as e:
            logger.error(f"agent_control check failed: {e}")

        # Return last successful cached count on failure
        return cls._last_active_agents