import json
import os
import time

from app.config import WAZUH_ALERT_FILE, POLL_INTERVAL
from schemas.report_schema import AlertObject


class WazuhParser:
    """
    Production-grade Wazuh streaming parser.

    Features
    --------
    ✅ Reads only NEW alerts (tail -f behavior)
    ✅ Detects log rotation automatically
    ✅ Constant memory usage
    ✅ Normalizes common Wazuh fields
    ✅ Preserves complete raw JSON
    """

    def __init__(self, file_path=WAZUH_ALERT_FILE):

        self.file_path = file_path
        self.file = None
        self.inode = None

        self._open_file()

    ########################################################
    # File Handling
    ########################################################

    def _open_file(self):

        if self.file:
            self.file.close()

        self.file = open(self.file_path, "r")

        self.inode = os.fstat(self.file.fileno()).st_ino

        # Ignore historical alerts
        self.file.seek(0, os.SEEK_END)

    def _check_rotation(self):

        try:

            current_inode = os.stat(self.file_path).st_ino

            if current_inode != self.inode:
                self._open_file()

        except FileNotFoundError:
            pass

    ########################################################
    # Field Extraction
    ########################################################

    def _extract_user(self, data):
        win_data = data.get("win", {})
        eventdata = win_data.get("eventdata", {})
        return (
            data.get("user")
            or data.get("srcuser")
            or data.get("username")
            or data.get("logname")
            or eventdata.get("user")
            or eventdata.get("subjectUserName")
            or eventdata.get("targetUserName")
        )

    def _extract_target_user(self, data):
        win_data = data.get("win", {})
        eventdata = win_data.get("eventdata", {})
        return (
            data.get("dstuser")
            or data.get("target_user")
            or eventdata.get("targetUserName")
        )

    def _extract_process(self, data):
        process_val = data.get("process")
        if isinstance(process_val, dict):
            return process_val.get("name")
        win_data = data.get("win", {})
        eventdata = win_data.get("eventdata", {})
        return (
            process_val
            or data.get("process_name")
            or data.get("image")
            or data.get("program")
            or eventdata.get("image")
            or eventdata.get("processName")
            or eventdata.get("parentImage")
        )

    def _extract_command(self, data):
        process_val = data.get("process")
        if isinstance(process_val, dict) and process_val.get("command_line"):
            return process_val.get("command_line")
        win_data = data.get("win", {})
        eventdata = win_data.get("eventdata", {})
        return (
            data.get("command")
            or data.get("cmd")
            or data.get("process_command_line")
            or eventdata.get("commandLine")
            or eventdata.get("parentCommandLine")
        )

    def _extract_mitre(self, rule):

        return rule.get("mitre", {})

    ########################################################
    # Alert Parsing
    ########################################################

    def _parse_alert(self, raw):

        rule = raw.get("rule", {})
        agent = raw.get("agent", {})
        manager = raw.get("manager", {})
        data = raw.get("data", {})

        return AlertObject(

            severity=rule.get("level", 0),

            host=agent.get("name", "Unknown"),

            agent_id=agent.get("id"),

            agent_ip=agent.get("ip"),

            manager=manager.get("name"),

            timestamp=raw.get("timestamp", ""),

            user=self._extract_user(data),

            target_user=self._extract_target_user(data),

            process=self._extract_process(data),

            command=self._extract_command(data),

            rule=str(rule.get("id", "")),

            description=rule.get("description", ""),

            location=raw.get("location"),

            full_log=raw.get("full_log") or raw.get("data", {}).get("win", {}).get("system", {}).get("message"),

            mitre=self._extract_mitre(rule),

            raw=raw
        )

    ########################################################
    # Streaming Generator
    ########################################################

    def stream(self):

        while True:

            self._check_rotation()

            line = self.file.readline()

            if not line:
                time.sleep(POLL_INTERVAL)
                continue

            line = line.strip()

            if not line:
                continue

            try:

                raw = json.loads(line)
                from app.config import DEBUG
                if DEBUG:
                    print("========== ALERT RECEIVED ==========", flush=True)
                    print(json.dumps(raw, indent=2), flush=True)
                    print("====================================", flush=True)

                parsed = self._parse_alert(raw)
                if DEBUG:
                    print("========== PARSED ALERT ==========", flush=True)
                    print(parsed, flush=True)
                    print("=================================", flush=True)
                yield parsed

            except json.JSONDecodeError as e:

                print(f"[JSON Error] {e}")

            except Exception as e:

                print(f"[Parser Error] {e}")

    ########################################################
    # Cleanup
    ########################################################

    def close(self):

        if self.file:
            self.file.close()