import uuid
import time
import logging
from typing import Optional, Dict, Any, List
from schemas.report_schema import AlertObject, RepresentativeEvidence

logger = logging.getLogger("IncidentRepository")


def extract_files_from_alert(alert: AlertObject) -> List[str]:
    files = []
    raw_data = alert.raw.get("data", {}) if alert.raw else {}
    for f_field in ["file", "file_path", "path", "filename"]:
        val = raw_data.get(f_field)
        if val:
            files.append(str(val))
    return list(set(files))


def extract_ips_from_alert(alert: AlertObject) -> List[str]:
    ips = []
    raw_data = alert.raw.get("data", {}) if alert.raw else {}
    src_ip = raw_data.get("srcip") or (alert.raw or {}).get("srcip") or raw_data.get("src_ip") or (alert.raw or {}).get("src_ip") or alert.agent_ip
    if src_ip and src_ip != "unknown":
        ips.append(str(src_ip))
    dst_ip = raw_data.get("dstip") or (alert.raw or {}).get("dstip") or raw_data.get("dst_ip") or (alert.raw or {}).get("dst_ip")
    if dst_ip and dst_ip != "unknown":
        ips.append(str(dst_ip))
    return list(set(ips))


def get_evidence_richness(alert: AlertObject) -> int:
    score = 0
    if alert.user: score += 1
    if alert.target_user: score += 1
    if alert.process: score += 1
    if alert.command: score += 1
    if alert.location: score += 1
    if alert.full_log: score += 1
    if alert.raw and isinstance(alert.raw, dict):
        score += len(alert.raw.get("data", {}))
    return score


class Incident:
    def __init__(self, incident_id: str, fingerprint: str, alert: AlertObject):
        self.incident_id = incident_id
        self.incident_fingerprint = fingerprint
        
        # Build initial RepresentativeEvidence
        self.representative_evidence = RepresentativeEvidence(
            representative_alert=alert,
            highest_severity_alert=alert,
            users=[alert.user] if alert.user else [],
            processes=[alert.process] if alert.process else [],
            commands=[alert.command] if alert.command else [],
            files=extract_files_from_alert(alert),
            ips=extract_ips_from_alert(alert),
            timeline_summary=f"Incident initiated by alert: {alert.description}",
            correlated_evidence=[]
        )
        
        self.occurrence_count = 1
        
        # Parse or default timestamps
        self.first_seen = self._parse_timestamp(alert.timestamp)
        self.last_seen = self.first_seen
        self.first_seen_str = alert.timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.first_seen))
        self.last_seen_str = self.first_seen_str
        
        self.current_severity = alert.severity
        self.evolution_history: List[Dict[str, Any]] = []
        
        # Setup Timeline
        self.timeline: List[Dict[str, Any]] = [
            {
                "timestamp": self.first_seen_str,
                "event": "INCIDENT_CREATED",
                "message": f"Incident created for rule {alert.rule} on host {alert.host}."
            }
        ]
        
        self.alert_trust_score = 0
        self.alert_trust_reasons: List[str] = []
        self.analysis_version = 0
        self.current_status = "NEW"  # NEW, ACTIVE, EVOLVED, RESOLVED, EXPIRED
        self.scenario: Optional[str] = None

    def _parse_timestamp(self, ts_str: str) -> float:
        if not ts_str:
            return time.time()
        try:
            ts = ts_str
            if "+" in ts:
                ts = ts.split("+")[0]
            elif "-" in ts and len(ts.split("-")) > 3:
                parts = ts.split("-")
                ts = "-".join(parts[:-1])
            ts = ts.replace("Z", "")
            from datetime import datetime
            return datetime.fromisoformat(ts).timestamp()
        except Exception:
            return time.time()

    def add_timeline_event(self, event_type: str, message: str, ts_str: Optional[str] = None):
        if not ts_str:
            ts_str = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.timeline.append({
            "timestamp": ts_str,
            "event": event_type,
            "message": message
        })

    def update_with_alert(self, alert: AlertObject):
        self.occurrence_count += 1
        alert_time = self._parse_timestamp(alert.timestamp)
        self.last_seen = alert_time
        self.last_seen_str = alert.timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(alert_time))
        
        # Update current severity to highest seen
        if alert.severity > self.current_severity:
            self.current_severity = alert.severity
            
        # Update highest severity alert reference
        if alert.severity > self.representative_evidence.highest_severity_alert.severity:
            self.representative_evidence.highest_severity_alert = alert

        # Update representative alert if new alert has higher severity
        # OR equal severity and richer evidence
        curr_rep = self.representative_evidence.representative_alert
        if (alert.severity > curr_rep.severity) or (
            alert.severity == curr_rep.severity and get_evidence_richness(alert) > get_evidence_richness(curr_rep)
        ):
            self.representative_evidence.representative_alert = alert

        # Append new evidence pieces
        evidence = self.representative_evidence
        if alert.user and alert.user not in evidence.users:
            evidence.users.append(alert.user)
        if alert.process and alert.process not in evidence.processes:
            evidence.processes.append(alert.process)
        if alert.command and alert.command not in evidence.commands:
            evidence.commands.append(alert.command)
            
        for f in extract_files_from_alert(alert):
            if f not in evidence.files:
                evidence.files.append(f)
        for ip in extract_ips_from_alert(alert):
            if ip not in evidence.ips:
                evidence.ips.append(ip)

        self.add_timeline_event(
            "ALERT_AGGREGATED",
            f"Aggregated alert occurrence {self.occurrence_count}: {alert.description}",
            self.last_seen_str
        )


class IncidentRepository:
    def __init__(self):
        self.incidents: Dict[str, Incident] = {}

    def create_incident(self, alert: AlertObject, fingerprint_hash: str) -> Incident:
        incident_id = uuid.uuid4().hex
        incident = Incident(incident_id, fingerprint_hash, alert)
        self.incidents[fingerprint_hash] = incident
        logger.info(f"Created new incident {incident_id} in repository.")
        return incident

    def get_incident(self, fingerprint_hash: str) -> Optional[Incident]:
        return self.incidents.get(fingerprint_hash)

    def update_incident(self, incident: Incident):
        if incident.incident_fingerprint in self.incidents:
            self.incidents[incident.incident_fingerprint] = incident

    def prune_expired_incidents(self, current_time: float, timeout_seconds: float):
        expired_keys = []
        for key, incident in self.incidents.items():
            if current_time - incident.last_seen > timeout_seconds:
                expired_keys.append(key)
                logger.info(f"Incident {incident.incident_id} expired due to inactivity timeout ({timeout_seconds}s).")
        for key in expired_keys:
            # Change status to EXPIRED before removing, or just delete from repository
            # Since the repository is the active cache, we delete it so it starts a new incident
            del self.incidents[key]
