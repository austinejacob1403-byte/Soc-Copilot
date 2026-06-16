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

                    # 2. Orchestrator
                    orchestrator_output = orchestrator.execute(alert)

                    # 3. Evidence Fusion
                    fusion_output = fusion.process(alert, orchestrator_output)

                    # 4. Trust Engine
                    trust = trust_engine.process(fusion_output)

                    # 5. Build presentation DashboardModel
                    dashboard_model = presentation.build_dashboard_model(
                        orchestrator_output,
                        trust,
                        alert=alert,
                        priority=priority
                    )

                    # 6. Store in priority-specific memory list (Newest first, max 100 per category)
                    p_upper = (dashboard_model.priority or "NON_COPILOT").upper()
                    with self.lock:
                        if p_upper == "COPILOT":
                            self.copilot_alerts.insert(0, dashboard_model)
                            if len(self.copilot_alerts) > 100:
                                self.copilot_alerts.pop()
                        else:
                            self.non_copilot_alerts.insert(0, dashboard_model)
                            if len(self.non_copilot_alerts) > 100:
                                self.non_copilot_alerts.pop()
                                
                        logger.info(f"Inserted into queue: {p_upper}")
                        logger.info(f"Queue size -> copilot: {len(self.copilot_alerts)}, non_copilot: {len(self.non_copilot_alerts)}")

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
            
            return {
                "manager_status": self.manager_status,
                "active_agents": self.active_agents,
                "alerts": alerts_dict
            }


# Global AlertManager instance
alert_manager = AlertManager()
