from schemas.report_schema import MitreTechnique


class MitreAgent:

    def process(self, alert):

        mitre = alert.mitre

        if not mitre:
            return []

        ids = mitre.get("id", [])
        techniques = mitre.get("technique", [])

        results = []

        for i in range(len(ids)):

            name = techniques[i] if i < len(techniques) else "Unknown"

            results.append(
                MitreTechnique(
                    id=ids[i],
                    name=name,
                    reason="Provided by Wazuh rule"
                )
            )

        return results