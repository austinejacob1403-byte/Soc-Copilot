import threading
import logging
import time

from parser.wazuh_parser import WazuhParser
from engines.alert_prioritization_engine import AlertPrioritizationEngine
from orchestrator.orchestrator import Orchestrator
from fusion.evidence_fusion import EvidenceFusion
from engines.trust_engine import TrustEngine
from presentation.presentation_layer import PresentationLayer
from utils.wazuh_status import WazuhStatus
from utils.mitre_enrichment import mitre_enrichment
from schemas.report_schema import LLMTrustInput

logger = logging.getLogger("AlertManager")
# Set logging level to INFO so we see the messages
logging.basicConfig(level=logging.INFO)


class AlertManager:

    def __init__(self):
        self.copilot_alerts = []
        self.non_copilot_alerts = []
        self.manager_status = "Checking..."
        self.active_agents = 0
        self.lock = threading.Lock()
        self.stream_thread = None
        self.status_thread = None
        self.running = False

    def start(self):
        if self.running:
            return
        self.running = True
        
        # 1. Start background alert stream thread
        self.stream_thread = threading.Thread(target=self._run_stream, daemon=True)
        self.stream_thread.start()
        
        # 2. Start background status updater thread
        self.status_thread = threading.Thread(target=self._run_status_updater, daemon=True)
        self.status_thread.start()
        
        logger.info("SOC Copilot Pipeline Started")
        logger.info("Starting background LLM preload...")
        
        # 3. Asynchronously preload Ollama model in a background daemon thread
        from utils.llm_client import preload_model
        threading.Thread(
            target=preload_model,
            daemon=True
        ).start()
        
        logger.info("AlertManager started")

    def stop(self):
        self.running = False
        logger.info("AlertManager background threads stopping.")

    def _run_stream(self):
        parser = None

        priority_engine = AlertPrioritizationEngine()
        orchestrator = Orchestrator()
        fusion = EvidenceFusion()
        trust_engine = TrustEngine()
        presentation = PresentationLayer()

        while self.running:
            if parser is None:
                try:
                    parser = WazuhParser()
                except Exception as e:
                    logger.error(f"Failed to initialize WazuhParser: {e}")
                    time.sleep(2)
                    continue

            try:
                for alert in parser.stream():
                    if not self.running:
                        break

                    logger.info(f"Received new alert: {alert.description or 'No desc'}")

                    # 1. Prioritization
                    priority = priority_engine.process(alert)
                    logger.info(f"Priority assigned: {priority.classification}")
                    
                    incident = priority.incident
                    requires_llm = priority.requires_llm

                    # Stage 4 Print
                    from app.config import DEBUG
                    if DEBUG:
                        print("========== ALERT MANAGER ==========", flush=True)
                        print("Received prioritization result", flush=True)
                        print(f"Incident: {incident.incident_id if incident else 'None'}", flush=True)
                        print(f"Requires LLM: {requires_llm}", flush=True)
                        print("===================================", flush=True)

                    rep_alert = incident.representative_evidence.representative_alert if incident else alert

                    # 2. Orchestration & Analysis routing
                    if requires_llm:
                        if priority.classification.upper() == "COPILOT":
                            # Run scenario classification downstream on the representative alert
                            mitre_context = mitre_enrichment.enrich_alert(rep_alert)
                            scenario = orchestrator.classify_scenario(rep_alert, mitre_context)
                            
                            # Downstream Scenario Transition Feedback Event
                            if incident.scenario and incident.scenario != scenario:
                                old_scenario = incident.scenario
                                incident.scenario = scenario
                                incident.current_status = "EVOLVED"
                                
                                # Add transition rule to evolution history
                                transition_change = {
                                    "rule": "ScenarioTransitionRule",
                                    "reason": f"Scenario transitioned from {old_scenario} to {scenario}."
                                }
                                incident.evolution_history.append(transition_change)
                                incident.add_timeline_event(
                                    "INCIDENT_EVOLVED",
                                    f"Evolution detected via ScenarioTransitionRule: Scenario transitioned from {old_scenario} to {scenario}",
                                    incident.last_seen_str
                                )
                            else:
                                incident.scenario = scenario
                            
                            # Execute downstream agent analysis
                            if DEBUG:
                                print("--> Entering Orchestrator", flush=True)
                            orchestrator_output = orchestrator.execute(rep_alert)
                            if DEBUG:
                                print("<-- Exiting Orchestrator", flush=True)
                            
                            # Stage 4 Print
                            if DEBUG:
                                print("========== FUSION INPUT ==========", flush=True)
                                print("Summary:", flush=True)
                                print(orchestrator_output.summary.description if (orchestrator_output and orchestrator_output.summary) else "None", flush=True)
                                print("\nInvestigation:", flush=True)
                                print("\n".join(orchestrator_output.investigation.steps) if (orchestrator_output and orchestrator_output.investigation) else "None", flush=True)
                                print("\nResponse:", flush=True)
                                print("\n".join(orchestrator_output.response.actions) if (orchestrator_output and orchestrator_output.response) else "None", flush=True)
                                print("==================================", flush=True)
                            
                            if DEBUG:
                                print("--> Entering Evidence Fusion", flush=True)
                            fusion_output = fusion.process(rep_alert, orchestrator_output)
                            if DEBUG:
                                print("<-- Exiting Evidence Fusion", flush=True)
                            
                            # Stage 5 Print
                            if DEBUG:
                                print("========== FUSION OUTPUT ==========", flush=True)
                                print(fusion_output, flush=True)
                                print("==================================", flush=True)
                            
                            # Increment version only after successful downstream LLM analysis completes
                            incident.analysis_version += 1
                            incident.current_status = "ACTIVE"
                            
                            # Stage 6 Print
                            llm_input = LLMTrustInput(
                                evidence=incident.representative_evidence,
                                incident_id=incident.incident_id,
                                occurrence_count=incident.occurrence_count,
                                analysis_version=incident.analysis_version,
                                agent_outputs={
                                    "summary": orchestrator_output.summary if orchestrator_output else None,
                                    "investigation": orchestrator_output.investigation if orchestrator_output else None,
                                    "response": orchestrator_output.response if orchestrator_output else None
                                },
                                fusion_output={
                                    "summary": fusion_output.summary if fusion_output else None,
                                    "mitre": fusion_output.mitre if fusion_output else [],
                                    "investigation": fusion_output.investigation_steps if fusion_output else [],
                                    "response": fusion_output.response_actions if fusion_output else [],
                                    "evidence": fusion_output.evidence if fusion_output else [],
                                    "missing_evidence": fusion_output.missing_evidence if fusion_output else []
                                },
                                mitre_enrichment=[]
                            )
                            if DEBUG:
                                print("========== TRUST ENGINE INPUT ==========", flush=True)
                                print(llm_input, flush=True)
                                print("========================================", flush=True)
                            
                            # Run trust engine
                            trust_engine = TrustEngine()
                            if DEBUG:
                                print("--> Entering Trust Engine", flush=True)
                            trust_assessment = trust_engine.process(llm_input)
                            if DEBUG:
                                print("<-- Exiting Trust Engine", flush=True)
                            
                            # Stage 7 Print
                            if DEBUG:
                                print("========== TRUST ENGINE OUTPUT ==========", flush=True)
                                print(f"Trust Score: {trust_assessment.trust_score}", flush=True)
                                print(f"Grounding: {trust_assessment.grounding}", flush=True)
                                print(f"Hallucination: {trust_assessment.hallucination}", flush=True)
                                print(f"Coverage: {trust_assessment.coverage}", flush=True)
                                print(f"Consistency: {trust_assessment.consistency}", flush=True)
                                print(f"Specificity: {trust_assessment.specificity}", flush=True)
                                print(f"Density: {trust_assessment.information_density}", flush=True)
                                print(f"Recommendation: {trust_assessment.analyst_recommendation}", flush=True)
                                print(f"Trust Factors: {trust_assessment.reasons}", flush=True)
                                print(f"Uncertainty Factors: {trust_assessment.trust_gap_analysis}", flush=True)
                                print(f"Explainability: {trust_assessment.explainability}", flush=True)
                                print("========================================", flush=True)
                            
                            # Stage 8 Print
                            if DEBUG:
                                print("========== PRESENTATION INPUT ==========", flush=True)
                                print(f"Orchestrator Output: {orchestrator_output}", flush=True)
                                print(f"Trust Assessment: {trust_assessment}", flush=True)
                                print(f"Alert: {rep_alert}", flush=True)
                                print(f"Priority: {priority}", flush=True)
                                print(f"Fusion Output: {fusion_output}", flush=True)
                                print(f"Incident: {incident}", flush=True)
                                print("========================================", flush=True)
                            
                            if DEBUG:
                                print("--> Entering Presentation Layer", flush=True)
                            dashboard_model = presentation.build_dashboard_model(
                                orchestrator_output=orchestrator_output,
                                trust_assessment=trust_assessment,
                                alert=rep_alert,
                                priority=priority,
                                fusion_output=fusion_output,
                                incident=incident
                            )
                            if DEBUG:
                                print("<-- Exiting Presentation Layer", flush=True)
                            
                            # Stage 8 DashboardModel Print
                            if DEBUG:
                                print("========== DASHBOARD MODEL ==========", flush=True)
                                print(dashboard_model, flush=True)
                                print("=====================================", flush=True)
                        else:
                            # NON_COPILOT new incident (no LLM pipeline execution)
                            incident.current_status = "ACTIVE"
                            dashboard_model = presentation.build_dashboard_model(
                                alert=rep_alert,
                                priority=priority,
                                orchestrator_output=None,
                                fusion_output=None,
                                incident=incident
                            )
                    else:
                        # Repeated alert (NO LLM execution) - retrieve existing card from queue and update it
                        found_model = None
                        with self.lock:
                            all_alerts = self.copilot_alerts + self.non_copilot_alerts
                            for m in all_alerts:
                                if m.incident_id == incident.incident_id:
                                    found_model = m
                                    break
                                    
                        if found_model:
                            found_model.occurrence_count = incident.occurrence_count
                            found_model.last_seen = incident.last_seen_str
                            found_model.timestamp = incident.last_seen_str
                            found_model.incident_status = incident.current_status
                            found_model.trust_score = incident.alert_trust_score
                            found_model.confidence = incident.current_status
                            found_model.uncertainty_explanation = f"Alert Trust Reasons: {', '.join(incident.alert_trust_reasons) if incident.alert_trust_reasons else 'No reasons evaluated.'}"
                            dashboard_model = found_model
                        else:
                            # Fallback if not found in list cache
                            dashboard_model = presentation.build_dashboard_model(
                                alert=rep_alert,
                                priority=priority,
                                orchestrator_output=None,
                                fusion_output=None,
                                incident=incident
                            )

                    # 6. Store in priority-specific memory list (Newest first, max 100 per category)
                    p_upper = (dashboard_model.priority or "NON_COPILOT").upper()
                    with self.lock:
                        # Determine if this is an update or a new insert
                        all_ids = [m.incident_id for m in self.copilot_alerts + self.non_copilot_alerts]
                        is_update = incident.incident_id in all_ids
                        
                        # In-place queue updates: remove old copies of this incident to prevent duplication
                        self.copilot_alerts = [m for m in self.copilot_alerts if m.incident_id != incident.incident_id]
                        self.non_copilot_alerts = [m for m in self.non_copilot_alerts if m.incident_id != incident.incident_id]
                        
                        if p_upper == "COPILOT":
                            self.copilot_alerts.insert(0, dashboard_model)
                            if len(self.copilot_alerts) > 100:
                                self.copilot_alerts.pop()
                        else:
                            self.non_copilot_alerts.insert(0, dashboard_model)
                            if len(self.non_copilot_alerts) > 100:
                                self.non_copilot_alerts.pop()
                                
                        # Print Stage 7 Queue
                        if DEBUG:
                            print("Queue Size: " + str(len(self.copilot_alerts) + len(self.non_copilot_alerts)), flush=True)
                            print("Inserted Incident: " + (incident.incident_id if not is_update else "None"), flush=True)
                            print("Updated Incident: " + (incident.incident_id if is_update else "None"), flush=True)

            except Exception as e:
                logger.error(f"Error in alert stream processing loop: {e}")
                parser = None  # Force re-initialization
                time.sleep(2)

    def _run_status_updater(self):
        while self.running:
            try:
                status = WazuhStatus.manager_status(force_refresh=True)
                agents = WazuhStatus.active_agents(force_refresh=True)
                with self.lock:
                    self.manager_status = status
                    self.active_agents = agents
            except Exception as e:
                logger.error(f"Error in status updater background task: {e}")
            
            # Poll status every 5 seconds
            time.sleep(5)

    def get_alerts_response(self):
        with self.lock:
            alerts_dict = {
                "copilot": [alert.dict() for alert in self.copilot_alerts],
                "non_copilot": [alert.dict() for alert in self.non_copilot_alerts]
            }
            total_alerts = len(alerts_dict["copilot"]) + len(alerts_dict["non_copilot"])
            logger.info(f"API served {total_alerts} alerts")
            
            resp = {
                "manager_status": self.manager_status,
                "active_agents": self.active_agents,
                "alerts": alerts_dict
            }
            
            from app.config import DEBUG
            if DEBUG:
                print("========== API ==========", flush=True)
                import json
                print(json.dumps(resp, indent=2), flush=True)
                print("=========================", flush=True)
            
            return resp


# Global AlertManager instance
alert_manager = AlertManager()
