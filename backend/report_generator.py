
class ReportGenerator:

    def generate_report(
        self,
        apk_name,
        static_report,
        behavior_report,
        mule_accounts
    ):

        static_score = static_report.get("risk_score", 0)
        behavior_score = behavior_report.get("risk_score", 0)

        combined_score = min(
            100,
            static_score + behavior_score
        )

        if combined_score >= 70:
            verdict = "HIGH RISK"
            recommendation = "Block the application and investigate immediately."

        elif combined_score >= 40:
            verdict = "SUSPICIOUS"
            recommendation = "Flag the application for security review."

        else:
            verdict = "LOW RISK"
            recommendation = "No major indicators detected by current checks."

        return {
            "apk_name": apk_name,
            "static_risk_score": static_score,
            "behavior_risk_score": behavior_score,
            "combined_risk_score": combined_score,
            "verdict": verdict,
            "static_findings": static_report.get("findings", []),
            "behavior_findings": behavior_report.get("findings", []),
            "mule_accounts": mule_accounts,
            "recommendation": recommendation
        }
