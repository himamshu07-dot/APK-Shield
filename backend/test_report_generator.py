from report_generator import ReportGenerator

generator = ReportGenerator()

static_report = {
    "risk_score": 35,
    "findings": [
        {"category": "API", "description": "Suspicious API"}
    ]
}

behavior_report = {
    "risk_score": 25,
    "findings": [
        {"category": "Behavior", "description": "Automated OTP"}
    ]
}

mule_accounts = [
    {"account": "MULE01"}
]

report = generator.generate_report(
    "demo.apk",
    static_report,
    behavior_report,
    mule_accounts
)

print(report)