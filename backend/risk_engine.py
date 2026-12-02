# APKShield Risk Engine

RISK_WEIGHTS = {
    "SEND_SMS": 20,
    "RECEIVE_SMS": 15,
    "READ_SMS": 15,
    "SYSTEM_ALERT_WINDOW": 15,
    "BIND_ACCESSIBILITY_SERVICE": 20,
    "BIND_DEVICE_ADMIN": 20,
    "READ_CALL_LOG": 12,
    "PROCESS_OUTGOING_CALLS": 10,
    "ACCESS_BACKGROUND_LOCATION": 10,
    "READ_CONTACTS": 5,
    "RECORD_AUDIO": 5,
    "READ_PHONE_STATE": 5,
    "REQUEST_INSTALL_PACKAGES": 3,
    "UPDATE_PACKAGES_WITHOUT_USER_ACTION": 3,
    "MANAGE_EXTERNAL_STORAGE": 3,
    "REQUEST_DELETE_PACKAGES": 2,
    "QUERY_ALL_PACKAGES": 1,
    "WRITE_SETTINGS": 1,
    "CAMERA": 2,
    "ACCESS_FINE_LOCATION": 2,
    "ACCESS_COARSE_LOCATION": 1,
    "GET_ACCOUNTS": 2,
    "READ_EXTERNAL_STORAGE": 1,
    "WRITE_EXTERNAL_STORAGE": 1,
    "RECEIVE_BOOT_COMPLETED": 1,
}

API_WEIGHTS = {
    "Runtime.exec": 4,
    "ProcessBuilder.start": 4,
    "URL.openConnection": 2,
}

API_DETECTION_WEIGHTS = {
    "sendTextMessage": ("SMS API", 12),
    "sendMultipartTextMessage": ("SMS API", 12),
    "getDeviceId": ("Device API", 5),
    "getSubscriberId": ("Device API", 5),
}


class RiskEngine:

    def __init__(self):
        self.findings = []

    def add_finding(self, category, description, weight):
        self.findings.append({
            "category": category,
            "description": description,
            "weight": weight
        })

    def analyze_permissions(self, permissions):
        seen = set()
        for permission in permissions:
            short_name = permission.split(".")[-1]
            if short_name in seen:
                continue
            if permission in RISK_WEIGHTS:
                seen.add(short_name)
                self.add_finding(
                    "Permission",
                    permission,
                    RISK_WEIGHTS[permission]
                )
            elif short_name in RISK_WEIGHTS:
                seen.add(short_name)
                self.add_finding(
                    "Permission",
                    short_name,
                    RISK_WEIGHTS[short_name]
                )

    def analyze_api_detections(self, api_detections):
        seen_methods = set()
        for detection in api_detections:
            method = detection.get("method", "")
            if method in API_DETECTION_WEIGHTS and method not in seen_methods:
                seen_methods.add(method)
                category, weight = API_DETECTION_WEIGHTS[method]
                self.add_finding(category, method, weight)

    def analyze_iocs(self, iocs):
        if iocs.get("upi_ids"):
            self.add_finding(
                "IOC",
                f"Hardcoded UPI IDs ({len(iocs['upi_ids'])})",
                10
            )
        if iocs.get("account_candidates"):
            self.add_finding(
                "IOC",
                f"Account number candidates ({len(iocs['account_candidates'])})",
                10
            )

    def analyze_static_report(self, analysis):
        """Evaluate permissions, accessibility services, DEX APIs, and IOCs for an APK."""
        perms = analysis.get("all_permissions") or analysis.get("permissions", [])
        self.analyze_permissions(perms)
        if analysis.get("accessibility_service_detected") and not any(
            f["description"] == "BIND_ACCESSIBILITY_SERVICE" for f in self.findings
        ):
            self.add_finding("Accessibility", "BIND_ACCESSIBILITY_SERVICE", 20)
        self.analyze_api_references(analysis.get("api_references", []))
        self.analyze_api_detections(analysis.get("api_detections", []))
        self.analyze_iocs(analysis.get("iocs", {}))

    def analyze_api_references(self, api_references):
        for reference in api_references:
            method = reference.get("method", "")
            class_name = reference.get("class", "")

            if "Runtime" in class_name and method == "exec":
                self.add_finding(
                    "API Reference",
                    "Runtime.exec",
                    API_WEIGHTS["Runtime.exec"]
                )

            elif "ProcessBuilder" in class_name and method == "start":
                self.add_finding(
                    "API Reference",
                    "ProcessBuilder.start",
                    API_WEIGHTS["ProcessBuilder.start"]
                )

            elif "URL" in class_name and method == "openConnection":
                self.add_finding(
                    "API Reference",
                    "URL.openConnection",
                    API_WEIGHTS["URL.openConnection"]
                )
    def analyze_behavior(self, behavior_events):
        behavior_weights = {
            "SMS_ACCESS": 20,
            "ACCESSIBILITY_ABUSE": 25,
            "OVERLAY_ACTIVITY": 15,
            "BACKGROUND_EXECUTION": 10,
            "AUTOMATED_OTP": 25
        }

        for event in behavior_events:
            if event in behavior_weights:
                self.add_finding(
                    "Behavior",
                    event,
                    behavior_weights[event]
                )
                

    def calculate_score(self):
        total = sum(item["weight"] for item in self.findings)
        return min(total, 100)
    def get_verdict(self):
        score = self.calculate_score()

        if score >= 70:
            return "MALICIOUS"
        elif score >= 40:
            return "SUSPICIOUS"
        else:
            return "LOW RISK"
    def get_report(self):
        return {
            "risk_score": self.calculate_score(),
            "verdict": self.get_verdict(),
            "total_findings": len(self.findings),
            "findings": self.findings
        }


if __name__ == "__main__":

    engine = RiskEngine()

    engine.analyze_permissions([
        "SEND_SMS",
        "READ_SMS",
        "READ_CONTACTS"
    ])

    engine.analyze_api_references([
        {
            "class": "Ljava/lang/Runtime;",
            "method": "exec"
        }
    ])
    engine.analyze_behavior([
        "SMS_ACCESS",
        "AUTOMATED_OTP"
    ])

    import json

    print("\nAPKShield Risk Report:")
    print(json.dumps(engine.get_report(), indent=4))