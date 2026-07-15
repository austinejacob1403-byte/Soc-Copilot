from schemas.report_schema import AlertObject, PrioritizationResult
import re
import time
import threading
import hashlib
import os
from datetime import datetime
from typing import Optional, Tuple, List, Dict, Any

from engines.incident_repository import IncidentRepository, Incident
from engines.alert_trust_engine import AlertTrustEngine


# ==========================================================
# Modular Evolution Rules
# ==========================================================

class EvolutionRule:
    def evaluate(self, incident: Incident, alert: AlertObject) -> Tuple[bool, str]:
        """
        Evaluates if the rule is triggered.
        Returns:
            is_triggered: bool
            reason: str describing the transition
        """
        raise NotImplementedError()


class SeverityIncreaseRule(EvolutionRule):
    def evaluate(self, incident: Incident, alert: AlertObject) -> Tuple[bool, str]:
        if alert.severity > incident.current_severity:
            return True, f"Severity increased from {incident.current_severity} to {alert.severity}."
        return False, ""


class SuccessfulAuthAfterFailureRule(EvolutionRule):
    def evaluate(self, incident: Incident, alert: AlertObject) -> Tuple[bool, str]:
        desc_curr = (alert.description or "").lower()
        log_curr = (alert.full_log or "").lower()
        curr_text = f"{desc_curr} {log_curr}".strip()
        is_success = any(w in curr_text for w in ["successful login", "session opened", "user logged in", "successful sudo to root executed"])
        
        if is_success:
            rep_alert = incident.representative_evidence.representative_alert
            desc_rep = (rep_alert.description or "").lower()
            log_rep = (rep_alert.full_log or "").lower()
            rep_text = f"{desc_rep} {log_rep}".strip()
            had_failure = any(w in rep_text for w in ["fail", "incorrect", "invalid", "unauthorized", "denied", "failed"])
            
            if had_failure:
                return True, "Successful authentication observed following repeated failures."
        return False, ""


class NewEvidenceRule(EvolutionRule):
    def evaluate(self, incident: Incident, alert: AlertObject) -> Tuple[bool, str]:
        evidence = incident.representative_evidence
        
        if alert.user and alert.user not in evidence.users:
            return True, f"New user entity identified: {alert.user}."
            
        if alert.process and alert.process not in evidence.processes:
            return True, f"New process execution identified: {alert.process}."
            
        if alert.command and alert.command not in evidence.commands:
            return True, f"New command execution identified: {alert.command}."
            
        from engines.incident_repository import extract_files_from_alert
        for f in extract_files_from_alert(alert):
            if f not in evidence.files:
                return True, f"New file path modified or accessed: {f}."
                
        from engines.incident_repository import extract_ips_from_alert
        for ip in extract_ips_from_alert(alert):
            if ip not in evidence.ips:
                return True, f"New origin/destination IP observed: {ip}."
                
        return False, ""


class AlertPrioritizationEngine:

    def __init__(self):
        self.lock = threading.Lock()
        
        # Incident aggregation elements (internal ownership)
        self.repository = IncidentRepository()
        self.alert_trust_engine = AlertTrustEngine()
        self.inactivity_timeout_seconds = float(os.environ.get("INCIDENT_INACTIVITY_TIMEOUT", 900.0))
        
        self.evolution_rules: List[EvolutionRule] = [
            SeverityIncreaseRule(),
            SuccessfulAuthAfterFailureRule(),
            NewEvidenceRule()
        ]

    def _extract_src_ip(self, alert: AlertObject) -> str:
        raw = alert.raw or {}
        data = raw.get("data", {})
        return str(
            data.get("srcip")
            or raw.get("srcip")
            or data.get("src_ip")
            or raw.get("src_ip")
            or alert.agent_ip
            or alert.host
            or "unknown"
        )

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
            return datetime.fromisoformat(ts).timestamp()
        except Exception:
            return time.time()

    def _generate_fingerprint(self, alert: AlertObject) -> str:
        rule_id = alert.rule
        host = alert.host or alert.agent_id or ""
        
        # 1. Primary Entity Candidate extraction
        primary_entity = ""
        raw_data = alert.raw.get("data", {}) if alert.raw else {}
        
        entity_candidates = [
            alert.user,
            alert.target_user,
            alert.process,
            raw_data.get("service"),
            raw_data.get("service_name"),
            raw_data.get("url"),
            raw_data.get("registry"),
            raw_data.get("registry_key"),
            raw_data.get("file"),
            raw_data.get("file_path"),
            raw_data.get("path"),
            alert.command
        ]
        for cand in entity_candidates:
            if cand:
                primary_entity = str(cand)
                break
                
        # 2. Origin Candidate extraction
        origin = ""
        src_ip = raw_data.get("srcip") or (alert.raw or {}).get("srcip") or raw_data.get("src_ip") or (alert.raw or {}).get("src_ip") or alert.agent_ip
        parent_proc = raw_data.get("parent_process") or raw_data.get("ppid") or raw_data.get("parent_process_name")
        app = raw_data.get("application") or raw_data.get("app")
        
        origin_candidates = [
            src_ip,
            parent_proc,
            app
        ]
        for cand in origin_candidates:
            if cand and cand != "unknown":
                origin = str(cand)
                break
                
        canonical = f"{rule_id}|{host}|{primary_entity}|{origin}"
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _resolve_scenario(self, alert: AlertObject) -> str:
        # Extract rule groups
        rule_groups = alert.raw.get("rule", {}).get("groups", []) if alert.raw else []
        groups = [g.lower() for g in rule_groups]
        
        rule_id = str(alert.rule)
        
        # Extract MITRE tactics from alert.mitre
        tactics = set()
        if alert.mitre:
            t_list = alert.mitre.get("tactic", [])
            if isinstance(t_list, list):
                for t in t_list:
                    tactics.add(str(t).lower())
            elif isinstance(t_list, str):
                tactics.add(t_list.lower())
                
        # 1. Rule ID check (highest confidence)
        if rule_id in ["5710", "5711", "5712", "5715", "5716", "5720", "5760", "5503", "2502"]:
            return "AUTHENTICATION"
        if rule_id in ["5402", "5404"]:
            return "PRIVILEGE_ESCALATION"
            
        # 2. Rule Groups check
        if any(w in groups for w in ["malware", "virus"]):
            return "MALWARE"
        if any(w in groups for w in ["ransomware"]):
            return "RANSOMWARE"
        if any(w in groups for w in ["authentication", "login", "auth", "invalid_login", "authentication_failed"]):
            return "AUTHENTICATION"
        if any(w in groups for w in ["privilege_escalation", "sudo"]):
            return "PRIVILEGE_ESCALATION"
        if any(w in groups for w in ["defense_evasion", "evasion"]):
            return "DEFENSE_EVASION"
        if any(w in groups for w in ["exfiltration"]):
            return "DATA_EXFILTRATION"
        if any(w in groups for w in ["persistence"]):
            return "PERSISTENCE"
        if any(w in groups for w in ["discovery"]):
            return "DISCOVERY"
        if any(w in groups for w in ["recon", "scan"]):
            return "RECON"
            
        # 3. MITRE Tactic check
        if "credential-access" in tactics or "credential access" in tactics:
            return "AUTHENTICATION"
        if "privilege-escalation" in tactics or "privilege escalation" in tactics:
            return "PRIVILEGE_ESCALATION"
        if "defense-evasion" in tactics or "defense evasion" in tactics:
            return "DEFENSE_EVASION"
        if "exfiltration" in tactics:
            return "DATA_EXFILTRATION"
        if "persistence" in tactics:
            return "PERSISTENCE"
        if "discovery" in tactics:
            return "DISCOVERY"
        if "reconnaissance" in tactics or "recon" in tactics:
            return "RECON"
        if "execution" in tactics:
            return "EXECUTION"
            
        # 4. Description matching as fallback
        desc = (alert.description or "").lower()
        log = (alert.full_log or "").lower()
        text = f"{desc} {log}".strip()
        
        if any(w in text for w in ["ransomware", "encrypt", "ransom note"]):
            return "RANSOMWARE"
        if any(w in text for w in ["exfiltration", "data staging"]):
            return "DATA_EXFILTRATION"
        if any(w in text for w in ["lateral movement", "remote desktop", "rdp", "psexec"]):
            return "LATERAL_MOVEMENT"
        if any(w in text for w in ["log clearing", "log deletion", "av disable"]):
            return "DEFENSE_EVASION"
        if any(w in text for w in ["sudo", "privilege elevation", "root access"]):
            return "PRIVILEGE_ESCALATION"
        if any(w in text for w in ["failed login", "ssh login", "failed password"]):
            return "AUTHENTICATION"
        if any(w in text for w in ["trojan", "backdoor", "coin miner", "malware", "virus"]):
            return "MALWARE"
        if any(w in text for w in ["powershell", "script execution", "bash command"]):
            return "EXECUTION"
            
        return "UNKNOWN"

    def process(self, alert: AlertObject) -> PrioritizationResult:
        src_ip = self._extract_src_ip(alert)
        current_time = self._parse_timestamp(alert.timestamp)

        # STEP 2 & 3: Update IncidentRepository and Incident State
        with self.lock:
            # 1. Expire stale incidents in the repository
            self.repository.prune_expired_incidents(current_time, self.inactivity_timeout_seconds)

            # 2. Compute fingerprint hash
            fingerprint_hash = self._generate_fingerprint(alert)

            # 3. Lookup incident
            incident = self.repository.get_incident(fingerprint_hash)

            if incident is None:
                # Create new incident (NEW state)
                incident = self.repository.create_incident(alert, fingerprint_hash)
                
                # Evaluate alert trust internally
                trust_score, trust_reasons = self.alert_trust_engine.process(incident)
                incident.alert_trust_score = trust_score
                incident.alert_trust_reasons = trust_reasons
                
                is_new_incident = True
            else:
                is_new_incident = False
                # Check modular evolution rules BEFORE updating the state
                triggered_rules = []
                for rule in self.evolution_rules:
                    triggered, reason = rule.evaluate(incident, alert)
                    if triggered:
                        triggered_rules.append({"rule": rule.__class__.__name__, "reason": reason})

                # Now update the incident state with the alert
                incident.update_with_alert(alert)

                if triggered_rules:
                    incident.evolution_history.extend(triggered_rules)
                    incident.current_status = "EVOLVED"
                    
                    # Record evolution events to timeline
                    for r in triggered_rules:
                        incident.add_timeline_event(
                            "INCIDENT_EVOLVED",
                            f"Evolution detected via {r['rule']}: {r['reason']}",
                            incident.last_seen_str
                        )
                else:
                    incident.current_status = "ACTIVE"

                # Recalculate alert trust on every update
                trust_score, trust_reasons = self.alert_trust_engine.process(incident)
                incident.alert_trust_score = trust_score
                incident.alert_trust_reasons = trust_reasons

            # Sync update back to repository
            self.repository.update_incident(incident)

        # STEP 4: Determine Incident Characteristics
        # Resolve scenario (from incident scenario or dynamically from alert)
        scenario = incident.scenario
        if not scenario:
            scenario = self._resolve_scenario(incident.representative_evidence.representative_alert)
            incident.scenario = scenario
            
        scenario_upper = scenario.upper()
        occurrence_count = incident.occurrence_count
        
        # STEP 5: Perform ONE deterministic classification
        is_evolved = (incident.current_status == "EVOLVED")
        
        # Pre-compute is_legit_sudo (Rule-based exceptions check)
        is_legit_sudo = False
        if str(alert.rule) == "5402" and not is_evolved:
            # Check high risk execution of the current alert
            rule_groups = alert.raw.get("rule", {}).get("groups", []) if alert.raw else []
            groups = [g.lower() for g in rule_groups]
            desc_lower = (alert.description or "").lower()
            log_lower = (alert.full_log or "").lower()
            text = f"{desc_lower} {log_lower}".strip()
            cmd_lower = (alert.command or "").lower()
            proc_lower = (alert.process or "").lower()
            
            is_high_risk_activity = (
                any(g in ["malware", "virus", "ransomware", "exfiltration", "defense_evasion", "evasion"] for g in groups)
                or any(w in text or w in proc_lower or w in cmd_lower for w in ["trojan", "backdoor", "miner", "coinminer", "powershell", "nc ", "netcat", "ncat", "bash -i", "/bin/sh", "/bin/bash", "mimikatz", "sekurlsa", "lsass"])
            )
            
            # Query preceding events from timeline + other incidents on same host
            has_preceding_failed_sudo = False
            has_preceding_auth_failure = False
            has_preceding_high_risk = False
            
            for inc in self.repository.incidents.values():
                if inc.incident_id != incident.incident_id:
                    inc_user = inc.representative_evidence.representative_alert.user
                    if inc_user and alert.user:
                        correlated = (inc_user == alert.user)
                    else:
                        correlated = (alert.host and inc.representative_evidence.representative_alert.host == alert.host)
                        
                    if correlated:
                        rep = inc.representative_evidence.representative_alert
                        rep_rule = str(rep.rule)
                        rep_groups = [g.lower() for g in (rep.raw.get("rule", {}).get("groups", []) if rep.raw else [])]
                        
                        if rep_rule in ["5401", "5404"] or ("sudo" in rep_groups and rep.severity >= 5):
                            has_preceding_failed_sudo = True
                        if rep_rule in ["5710", "5711", "5712", "5716", "5720", "5760", "5503", "2502"]:
                            if rep_rule != "5715":
                                has_preceding_auth_failure = True
                        if inc.current_status == "EVOLVED" or rep_rule in ["80001", "10005"] or "malware" in rep_groups:
                            has_preceding_high_risk = True
            
            firedtimes = int(alert.raw.get("rule", {}).get("firedtimes", 1)) if alert.raw else 1
            is_low_severity = alert.severity <= 3
            is_first_fire = firedtimes == 1
            
            if is_low_severity and is_first_fire and not is_high_risk_activity and not has_preceding_failed_sudo and not has_preceding_auth_failure and not has_preceding_high_risk:
                is_legit_sudo = True

        classification = "NON_COPILOT"
        routing_reason = "Low Severity Noise"
        
        # Build Decision Path in exact order of Rule Priority:
        # 1 Incident Scenario -> 2 Incident Evolution -> 3 Occurrence Count -> 4 Severity -> 5 Rule-based Exceptions
        scenario_title = scenario_upper.title() if scenario_upper != "RECON" else "Recon"
        decision_path = ["Incident Scenario", scenario_title]
        
        # 1. Incident Scenario Check
        if scenario_upper in ["MALWARE", "RANSOMWARE", "EXECUTION", "DEFENSE_EVASION", "PRIVILEGE_ESCALATION", "CREDENTIAL_DUMPING", "PERSISTENCE", "DATA_EXFILTRATION"]:
            if scenario_upper == "PRIVILEGE_ESCALATION" and is_legit_sudo:
                # Benign sudo is handled as a rule-based exception below
                pass
            else:
                classification = "COPILOT"
                routing_reason = f"{scenario_upper.replace('_', ' ').title()}"
                decision_path.append("Classification = COPILOT")
            
        elif scenario_upper == "AUTHENTICATION":
            decision_path.append(f"Occurrences = {occurrence_count}")
            if occurrence_count == 1:
                classification = "NON_COPILOT"
                routing_reason = "Single authentication failure"
                decision_path.extend(["Authentication Threshold >=3", "Classification = NON_COPILOT"])
            elif occurrence_count == 2:
                classification = "NON_COPILOT"
                routing_reason = "Authentication activity"
                decision_path.extend(["Authentication Threshold >=3", "Classification = NON_COPILOT"])
            else:
                classification = "COPILOT"
                routing_reason = "Authentication brute-force detected"
                decision_path.extend(["Authentication Threshold >=3", "Classification = COPILOT"])
                
        elif scenario_upper == "DISCOVERY":
            decision_path.append(f"Occurrences = {occurrence_count}")
            if occurrence_count < 5:
                classification = "NON_COPILOT"
                routing_reason = "Discovery threshold not met"
                decision_path.extend(["Discovery Threshold >=5", "Classification = NON_COPILOT"])
            else:
                classification = "COPILOT"
                routing_reason = "Discovery brute force detected"
                decision_path.extend(["Discovery Threshold >=5", "Classification = COPILOT"])
                
        elif scenario_upper == "RECON":
            classification = "COPILOT"
            routing_reason = "Reconnaissance"
            decision_path.extend(["Large scan", "Classification = COPILOT"])
            
        else:
            # Fall through scenarios continue to Evolution check
            pass
            
        # If not yet classified by Scenario, proceed with priority order
        if classification == "NON_COPILOT" and routing_reason == "Low Severity Noise":
            # 2. Incident Evolution Check
            decision_path.append(f"Incident Evolution: {'EVOLVED' if is_evolved else 'None'}")
            
            if is_evolved:
                classification = "COPILOT"
                routing_reason = "Incident evolution detected"
                decision_path.append("Classification = COPILOT")
            else:
                # 3. Occurrence Count Check
                decision_path.append(f"Occurrences = {occurrence_count}")
                
                # 4. Severity Check
                severity = alert.severity
                decision_path.append(f"Severity = {severity}")
                
                # 5. Rule-based Exceptions Check
                decision_path.append(f"Rule-based Exception: {'Legit Sudo' if is_legit_sudo else 'None'}")
                
                if is_legit_sudo:
                    classification = "NON_COPILOT"
                    routing_reason = "Legitimate successful sudo"
                    decision_path.append("Classification = NON_COPILOT")
                elif severity >= 10:
                    classification = "COPILOT"
                    routing_reason = "High Severity Fallback"
                    decision_path.extend(["High Severity >=10", "Classification = COPILOT"])
                else:
                    classification = "NON_COPILOT"
                    routing_reason = "Low Severity Noise"
                    decision_path.append("Classification = NON_COPILOT")
                    
        # Double check: if it was a benign sudo, ensure we set correct reason and classification even if checked under scenario
        if is_legit_sudo:
            classification = "NON_COPILOT"
            routing_reason = "Legitimate successful sudo"

        # Determine if LLM pipeline should be executed
        previous_classification = getattr(incident, "classification", "NON_COPILOT")
        is_new_upgrade = (previous_classification == "NON_COPILOT" and classification == "COPILOT")
        
        # Keep classification synced on incident
        incident.classification = classification
        
        requires_llm = is_new_incident or is_new_upgrade or (incident.current_status == "EVOLVED")
        
        # Scoring signal based on classification and reason for compatibility
        if classification == "COPILOT":
            if routing_reason == "High Severity Fallback":
                routing_score = 100
            elif routing_reason == "Authentication brute-force detected":
                routing_score = 90
            else:
                routing_score = 85
        else:
            if routing_reason == "Legitimate successful sudo":
                routing_score = 15
            elif routing_reason in ["Single authentication failure", "Authentication activity"]:
                routing_score = 25
            else:
                routing_score = min(alert.severity * 5, 50)
        routing_score = max(0, min(100, routing_score))

        # Build prioritization result
        result = PrioritizationResult(
            suspicion_score=routing_score,
            classification=classification,
            routing_reason=routing_reason,
            incident=incident,
            requires_llm=requires_llm,
            decision_path=decision_path
        )

        # Logging output
        print("========== PRIORITIZATION DECISION ==========", flush=True)
        print(f"Incident ID: {incident.incident_id}", flush=True)
        print(f"Scenario: {scenario_upper}", flush=True)
        print(f"Occurrences: {occurrence_count}", flush=True)
        print(f"Severity: {alert.severity}", flush=True)
        print(f"Evolution: {incident.current_status}", flush=True)
        print("Decision Path:", flush=True)
        print("\n↓\n".join(decision_path), flush=True)
        print(f"Classification: {classification}", flush=True)
        print(f"Reason: {routing_reason}", flush=True)
        print("=============================================", flush=True)

        return result

    def apply_occurrence_escalation(self, incident, prioritization_result):
        # This method is effectively deprecated/overridden by the logic in process()
        pass