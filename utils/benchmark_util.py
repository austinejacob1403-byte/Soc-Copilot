import time
import json
import logging
from typing import List, Dict, Any, Optional

from orchestrator.orchestrator import Orchestrator
from fusion.evidence_fusion import EvidenceFusion
from utils.mitre_enrichment import mitre_enrichment
from schemas.report_schema import AlertObject, OrchestratorOutput, IncidentSummary, InvestigationOutput, ResponseOutput

logger = logging.getLogger("BenchmarkUtil")

class Timer:
    """
    A reusable timing utility context manager.
    """
    def __init__(self):
        self.elapsed = 0.0
        self._start = None

    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.elapsed = time.perf_counter() - self._start


class BenchmarkResult:
    """
    Report structure to store execution times for every stage of the pipeline.
    """
    def __init__(
        self,
        scenario_time: float,
        mitre_time: float,
        summary_time: float,
        investigation_time: float,
        response_time: float,
        fusion_time: float,
        total_time: float
    ):
        self.scenario_time = scenario_time
        self.mitre_time = mitre_time
        self.summary_time = summary_time
        self.investigation_time = investigation_time
        self.response_time = response_time
        self.fusion_time = fusion_time
        self.total_time = total_time

    def to_dict(self) -> Dict[str, float]:
        return {
            "scenario_time": self.scenario_time,
            "mitre_time": self.mitre_time,
            "summary_time": self.summary_time,
            "investigation_time": self.investigation_time,
            "response_time": self.response_time,
            "fusion_time": self.fusion_time,
            "total_time": self.total_time
        }


def print_benchmark_report(result: BenchmarkResult):
    """
    Prints a formatted report of a single benchmark run.
    """
    print("---")
    print()
    print("## SOC COPILOT BENCHMARK")
    print()
    print(f"Scenario Classification : {result.scenario_time:.2f} sec")
    print(f"MITRE Enrichment        : {result.mitre_time:.2f} sec")
    print(f"Summary Agent          : {result.summary_time:.2f} sec")
    print(f"Investigation Agent    : {result.investigation_time:.2f} sec")
    print(f"Response Agent         : {result.response_time:.2f} sec")
    print(f"Evidence Fusion        : {result.fusion_time:.2f} sec")
    print()
    print(f"TOTAL PIPELINE         : {result.total_time:.2f} sec")
    print()
    print("---")


class PipelineBenchmarker:
    """
    Orchestrates benchmarking across one or multiple alerts, records timing results,
    computes averages, and saves results.
    """
    def __init__(self):
        self.results: List[BenchmarkResult] = []
        self.orchestrator = Orchestrator()
        self.fusion = EvidenceFusion()

    def benchmark(self, alert: AlertObject) -> BenchmarkResult:
        # Measure total pipeline run time
        pipeline_timer = Timer()
        with pipeline_timer:
            # 1. MITRE Enrichment Time
            mitre_timer = Timer()
            with mitre_timer:
                mitre_context = mitre_enrichment.enrich_alert(alert)
            mitre_time = mitre_timer.elapsed

            # Ensure mitre_context is transformed to dictionary view format
            if not isinstance(mitre_context, dict):
                mitre_context_dict = mitre_enrichment.transform_to_views(mitre_context)
            else:
                mitre_context_dict = mitre_context

            # 2. Scenario Classification Time
            scenario_timer = Timer()
            with scenario_timer:
                scenario = self.orchestrator.classify_scenario(alert, mitre_context)
            scenario_time = scenario_timer.elapsed

            # 3. Standardized incident context dictionary
            incident = {
                "alert": alert,
                "scenario": scenario,
                "mitre_context": mitre_context,
                "summary_mitre": mitre_context_dict["summary_context"],
                "investigation_mitre": mitre_context_dict["investigation_context"],
                "response_mitre": mitre_context_dict["response_context"],
                "metadata": {}
            }

            # 4. Summary Agent Time
            summary_timer = Timer()
            with summary_timer:
                try:
                    summary_result = self.orchestrator.summary_agent.process(incident)
                except Exception as e:
                    logger.error(f"Agent 'summary' failed: {e}")
                    summary_result = IncidentSummary(
                        title=alert.description,
                        description=f"Error running summary agent. Security alert details: {alert.description}.",
                        severity_assessment="Risk Level: Medium - Failed to process summary agent."
                    )
                if summary_result is None:
                    summary_result = IncidentSummary(title=alert.description, description="Incident summary unavailable.", severity_assessment="Risk Level: Low")
            summary_time = summary_timer.elapsed

            # 5. Investigation Agent Time
            investigation_timer = Timer()
            with investigation_timer:
                try:
                    investigation_result = self.orchestrator.investigation_agent.process(incident)
                except Exception as e:
                    logger.error(f"Agent 'investigation' failed: {e}")
                    investigation_result = InvestigationOutput(
                        steps=["Collect and analyze security logs from host.", "Verify integrity of systems involved."]
                    )
                if investigation_result is None:
                    investigation_result = InvestigationOutput(steps=["Review security alerts and host configuration."])
            investigation_time = investigation_timer.elapsed

            # 6. Response Agent Time
            response_timer = Timer()
            with response_timer:
                try:
                    response_result = self.orchestrator.response_agent.process(incident)
                except Exception as e:
                    logger.error(f"Agent 'response' failed: {e}")
                    response_result = ResponseOutput(
                        actions=["Isolate host and perform investigation.", "Rotate credentials if compromised."]
                    )
                if response_result is None:
                    response_result = ResponseOutput(actions=["Assess host state and monitor logs."])
            response_time = response_timer.elapsed

            # Construct OrchestratorOutput
            orchestrator_output = OrchestratorOutput(
                summary=summary_result,
                investigation=investigation_result,
                response=response_result
            )

            # 7. Evidence Fusion Time
            fusion_timer = Timer()
            with fusion_timer:
                _ = self.fusion.process(alert, orchestrator_output)
            fusion_time = fusion_timer.elapsed

        total_time = pipeline_timer.elapsed

        result = BenchmarkResult(
            scenario_time=scenario_time,
            mitre_time=mitre_time,
            summary_time=summary_time,
            investigation_time=investigation_time,
            response_time=response_time,
            fusion_time=fusion_time,
            total_time=total_time
        )
        self.results.append(result)
        return result

    def get_averages(self) -> Dict[str, float]:
        if not self.results:
            return {
                "average_summary_time": 0.0,
                "average_investigation_time": 0.0,
                "average_response_time": 0.0,
                "average_total_time": 0.0
            }
        n = len(self.results)
        return {
            "average_summary_time": sum(r.summary_time for r in self.results) / n,
            "average_investigation_time": sum(r.investigation_time for r in self.results) / n,
            "average_response_time": sum(r.response_time for r in self.results) / n,
            "average_total_time": sum(r.total_time for r in self.results) / n
        }

    def print_averages(self):
        averages = self.get_averages()
        print("---")
        print()
        print("## AVERAGE METRICS")
        print()
        print(f"Average Summary Time       : {averages['average_summary_time']:.2f} sec")
        print(f"Average Investigation Time : {averages['average_investigation_time']:.2f} sec")
        print(f"Average Response Time      : {averages['average_response_time']:.2f} sec")
        print(f"Average Total Time         : {averages['average_total_time']:.2f} sec")
        print()
        print("---")

    def save_results(self, filepath: str = "benchmark_results.json"):
        averages = self.get_averages()
        data = {
            "runs": [r.to_dict() for r in self.results],
            "averages": averages
        }
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
