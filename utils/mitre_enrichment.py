import json
import logging
from pathlib import Path
from typing import Optional, List, Dict, Any

logger = logging.getLogger("MitreEnrichment")

# Resolve absolute path to mitre_attack.json relative to project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_FILE = PROJECT_ROOT / "data" / "mitre_attack.json"

MITRE_INDEX: Dict[str, Any] = {}

def load_mitre_db():
    global MITRE_INDEX
    if not DB_FILE.exists():
        logger.error(f"MITRE database file not found at {DB_FILE}")
        return

    try:
        with open(DB_FILE, "r", encoding="utf-8") as f:
            MITRE_INDEX = json.load(f)
        logger.info(f"Successfully loaded {len(MITRE_INDEX)} techniques into MITRE in-memory index.")
    except Exception as e:
        logger.error(f"Error loading MITRE database: {e}")

# Load the database once when the module is imported
load_mitre_db()


class EnrichedMitreContext(list):
    """
    A subclass of list containing raw technique records that also supports dict-like key lookups
    for agent-specific context views to maintain strict backward compatibility.
    """
    def __init__(self, items, views):
        super().__init__(items)
        self._views = views

    def __getitem__(self, key):
        if isinstance(key, str):
            if key in self._views:
                return self._views[key]
            raise KeyError(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        if isinstance(key, str) and key in self._views:
            return self._views[key]
        return default


class MitreEnrichmentService:
    
    @staticmethod
    def get_enrichment(mitre_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve enriched MITRE ATT&CK technique details in O(1) time.
        """
        # Canonicalize input ID (e.g. strip whitespace, capitalize)
        cleaned_id = str(mitre_id).strip().upper()
        return MITRE_INDEX.get(cleaned_id)

    @classmethod
    def transform_to_views(cls, enriched_list: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """
        Transforms a raw list of enriched MITRE technique dicts into four filtered agent-specific views.
        """
        summary_list = []
        mitre_list = []
        investigation_list = []
        response_list = []

        for tech in enriched_list:
            # 1. Summary view
            desc = tech.get("description", "")
            # Extract first paragraph for short description
            paragraphs = [p.strip() for p in desc.split("\n") if p.strip()]
            short_desc = paragraphs[0] if paragraphs else ""
            summary_list.append({
                "id": tech.get("id"),
                "name": tech.get("name"),
                "tactics": tech.get("tactics", []),
                "description": short_desc
            })

            # 2. MITRE view
            mitre_list.append({
                "id": tech.get("id"),
                "name": tech.get("name"),
                "tactics": tech.get("tactics", []),
                "description": desc,
                "procedure_examples": tech.get("procedure_examples", [])
            })

            # 3. Investigation view
            detection_str = tech.get("detection", "")
            if detection_str:
                det_guidance = [line.strip() for line in detection_str.split("\n") if line.strip()]
            else:
                det_guidance = ["No detection guidance available."]
            # Explicitly cap at maximum 3 most relevant entries
            det_guidance = det_guidance[:3]
            investigation_list.append({
                "id": tech.get("id"),
                "name": tech.get("name"),
                "detection_guidance": det_guidance
            })

            # 4. Response view
            mitigations_list = []
            for m in tech.get("mitigations", []):
                m_name = m.get("name", "Unknown Mitigation")
                m_desc = m.get("description", "No description available.")
                mitigations_list.append(f"{m_name}: {m_desc}")
            # Explicitly cap at maximum 5 most relevant entries
            mitigations_list = mitigations_list[:5]
            if not mitigations_list:
                mitigations_list = ["No mitigation recommendations available."]
            response_list.append({
                "id": tech.get("id"),
                "name": tech.get("name"),
                "mitigations": mitigations_list
            })

        return {
            "summary_context": summary_list,
            "mitre_context": mitre_list,
            "investigation_context": investigation_list,
            "response_context": response_list
        }

    @classmethod
    def enrich_alert(cls, alert) -> EnrichedMitreContext:
        """
        Extract MITRE IDs from parsed alert and return their enriched details as agent-specific views.
        """
        empty_context = EnrichedMitreContext([], {
            "summary_context": [],
            "mitre_context": [],
            "investigation_context": [],
            "response_context": []
        })
        if not alert or not hasattr(alert, "mitre") or not alert.mitre:
            return empty_context

        mitre_ids = []
        if isinstance(alert.mitre, dict):
            mitre_ids = alert.mitre.get("id", [])
        
        # If it's a single ID or list, normalize it
        if isinstance(mitre_ids, str):
            mitre_ids = [mitre_ids]

        enriched = []
        for mid in mitre_ids:
            detail = cls.get_enrichment(mid)
            if detail:
                enriched.append(detail)
            else:
                # If not recognized in our database, we can still provide a basic fallback dict
                # to avoid breaking contract, but here it's better to log it
                logger.debug(f"MITRE ID {mid} not found in local ATT&CK database.")

        views = cls.transform_to_views(enriched)
        return EnrichedMitreContext(enriched, views)

# Global instance for easy import
mitre_enrichment = MitreEnrichmentService()
