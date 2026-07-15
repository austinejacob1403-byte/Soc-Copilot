import logging
from typing import List, Dict, Any, Tuple

logger = logging.getLogger("AlertTrustEngine")


class AlertTrustEngine:
    """
    Evaluates the reliability/credibility of an aggregated Incident using temporal behavior,
    occurrence history, correlated evidence, and incident evolution.
    """

    def process(self, incident: Any) -> Tuple[int, List[str]]:
        """
        Evaluates the trust/credibility score for the given incident.
        Returns:
            trust_score: int (0 to 100)
            reasons: List[str] explaining the evaluation
        """
        reasons = []
        score = 80  # Baseline trust/credibility score

        # 1. Occurrence History
        count = incident.occurrence_count
        if count == 1:
            reasons.append("Single alert occurrence (baseline credibility).")
        elif 2 <= count <= 5:
            score += 5
            reasons.append(f"Repeated alert occurrences ({count}) increases incident confidence.")
        else:
            score += 15
            reasons.append(f"High-frequency alert occurrences ({count}) strongly indicates a sustained event.")

        # 2. Temporal Behavior
        first_seen = getattr(incident, "first_seen", None)
        last_seen = getattr(incident, "last_seen", None)

        if isinstance(first_seen, (int, float)) and isinstance(last_seen, (int, float)):
            duration = last_seen - first_seen
            if duration > 0 and count > 1:
                rate = duration / count
                if rate < 2.0:
                    score += 10
                    reasons.append(f"Rapid execution interval (average {rate:.2f}s per alert) correlates with automation/brute-forcing.")
                elif rate < 10.0:
                    score += 5
                    reasons.append(f"Moderate execution interval (average {rate:.2f}s per alert).")
                else:
                    reasons.append(f"Dispersed execution interval (average {rate:.2f}s per alert).")

        # 3. Correlated Evidence
        evidence = getattr(incident, "representative_evidence", None)
        if evidence:
            num_ips = len(getattr(evidence, "ips", []))
            num_users = len(getattr(evidence, "users", []))
            num_procs = len(getattr(evidence, "processes", []))
            num_cmds = len(getattr(evidence, "commands", []))

            if num_ips > 1:
                score += 5
                reasons.append(f"Correlated activity from multiple origin IPs ({num_ips}).")
            if num_users > 1:
                score += 5
                reasons.append(f"Correlated activity affecting multiple user targets ({num_users}).")
            if num_procs > 1:
                score += 10
                reasons.append(f"Correlated execution involving multiple processes ({num_procs}).")
            if num_cmds > 1:
                score += 5
                reasons.append("Correlated activity involving multiple execution commands.")

            # Correlated evidence items
            if getattr(evidence, "correlated_evidence", None):
                score += 5
                reasons.append("Correlated context confirms security telemetry matches.")

        # 4. Incident Evolution & Timelines
        status = getattr(incident, "current_status", "NEW")
        if status == "EVOLVED":
            score += 10
            reasons.append("Incident evolution detected (multi-stage progression confirmed).")

        evolution_history = getattr(incident, "evolution_history", [])
        for change in evolution_history:
            rule_fired = change.get("rule", "")
            if "SuccessfulAuthAfterFailureRule" in rule_fired:
                score += 15
                reasons.append("Critical state transition: Successful authentication observed following failure sequence.")
            elif "SeverityIncreaseRule" in rule_fired:
                score += 5
                reasons.append("Escalation transition: Severity increase observed during incident lifecycle.")

        # Cap score to 0 - 100 range
        final_score = max(0, min(100, score))
        return final_score, reasons
