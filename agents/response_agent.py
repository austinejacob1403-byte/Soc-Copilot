from schemas.report_schema import ResponseOutput


class ResponseAgent:

    def process(self, alert):

        return ResponseOutput(

            actions=[

                "Notify analyst",

                "Monitor activity"

            ]

        )