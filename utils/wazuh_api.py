import requests
import urllib3

urllib3.disable_warnings()

BASE_URL = "https://127.0.0.1:55000"

USERNAME = "wazuh-wui"

PASSWORD = "NeyGhu+VWfi1bEXAU30wYF.DX0w6IfPC"


class WazuhAPI:

    @staticmethod
    def get_token():

        response = requests.get(
            f"{BASE_URL}/security/user/authenticate?raw=true",
            auth=(USERNAME, PASSWORD),
            verify=False,
            timeout=2.0
        )

        response.raise_for_status()

        return response.text

    @classmethod
    def get_active_agents(cls):

        token = cls.get_token()

        response = requests.get(

            f"{BASE_URL}/agents?status=active",

            headers={
                "Authorization": f"Bearer {token}"
            },

            verify=False,
            timeout=2.0

        )

        response.raise_for_status()

        data = response.json()

        agents = data["data"]["affected_items"]

        # Ignore manager (ID 000)

        agents = [

            agent

            for agent in agents

            if agent["id"] != "000"

        ]

        return len(agents)

    @classmethod
    def get_manager_status(cls):

        try:

            cls.get_token()

            return "Online"

        except:

            return "Offline"