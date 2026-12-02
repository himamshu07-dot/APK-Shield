import json
import os
import sys
import tempfile
import unittest
from email.message import EmailMessage
from io import BytesIO
from unittest.mock import patch

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(BACKEND_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import app as flask_app
from email_analyzer import BulkEmailAnalyzer, EMAIL_RISK_CONFIG


CLEAN_APK_PATH = os.path.join(PROJECT_DIR, "samples", "clean_demo.apk")


def build_eml(
    sender,
    subject,
    body_text,
    html_body=None,
    reply_to=None,
    attachments=None,
):
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "user@example.com"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(body_text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    for att_name, att_bytes in (attachments or []):
        msg.add_attachment(
            att_bytes,
            maintype="application",
            subtype="vnd.android.package-archive",
            filename=att_name,
        )
    return msg.as_bytes()


class TestBulkEmailAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(CLEAN_APK_PATH, "rb") as f:
            cls.clean_apk_bytes = f.read()

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.analyzer = BulkEmailAnalyzer(quarantine_dir=self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_01_normal_promotional_email_no_attachment(self):
        eml = build_eml(
            sender="Store Deals <deals@shop-example.com>",
            subject="Black Friday Sale! Limited offer - claim now",
            body_text="Enjoy 40% off winter deals at https://shop-example.com/deals",
        )
        res = self.analyzer.analyze_batch([{"filename": "promo.eml", "bytes": eml}])
        self.assertEqual(res["summary"]["emails_processed"], 1)
        self.assertEqual(res["summary"]["apk_attachments_detected"], 0)
        email_res = res["emails"][0]
        # Promotional language alone must not be classified as SUSPICIOUS or HIGH RISK
        self.assertEqual(email_res["verdict"], "LOW RISK")
        self.assertLess(email_res["combined_threat_score"], 40)

    def test_02_normal_email_with_legitimate_apk(self):
        eml = build_eml(
            sender="App Release <releases@fdroid-example.org>",
            subject="App build shared for testing",
            body_text="Attached is the requested open-source build.",
            attachments=[("clean_demo.apk", self.clean_apk_bytes)],
        )
        res = self.analyzer.analyze_batch([{"filename": "legit_apk.eml", "bytes": eml}])
        email_res = res["emails"][0]
        self.assertEqual(res["summary"]["apk_attachments_detected"], 1)
        self.assertEqual(email_res["quarantine_status"], "QUARANTINED")
        self.assertEqual(email_res["verdict"], "LOW RISK")

    def test_03_email_with_suspicious_url_and_shortener(self):
        eml = build_eml(
            sender='"HDFC Support" <promo@alert-update.xyz>',
            subject="Account suspended - verify immediately",
            body_text=(
                "Click https://bit.ly/fake-kyc or download update "
                "http://198.51.100.10/security-update.apk now."
            ),
            reply_to="collector@other-domain.xyz",
        )
        res = self.analyzer.analyze_batch([{"filename": "phish_url.eml", "bytes": eml}])
        email_res = res["emails"][0]
        self.assertGreaterEqual(email_res["suspicious_urls_count"], 2)
        self.assertEqual(email_res["verdict"], "HIGH RISK")
        self.assertGreaterEqual(email_res["email_risk_score"], 70)

    def test_04_email_with_apk_having_suspicious_permissions(self):
        fake_apk = b"PK\x03\x04suspicious-test-apk-bytes"
        eml = build_eml(
            sender='"Bank Alert" <alerts@fake-bank.xyz>',
            subject="Verify immediately: security update required",
            body_text="Install the attached security update immediately.",
            attachments=[("bank_update.apk", fake_apk)],
        )
        mocked_analysis = {
            "apk_name": "bank_update.apk",
            "package_name": "com.fake.banker",
            "permissions": [
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
            "all_permissions": [
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.SEND_SMS",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
            "accessibility_service_detected": True,
            "api_detections": [{"category": "SMS", "class": "SmsManager", "method": "sendTextMessage"}],
            "api_references": [{"category": "Command Execution", "class": "Ljava/lang/Runtime;", "method": "exec"}],
            "iocs": {"urls": [], "upi_ids": ["mule@okaxis"], "account_candidates": []},
            "dex_method_counts": {"sendText": 5, "getDeviceId": 4},
        }
        with patch("email_analyzer.analyze_apk", return_value=mocked_analysis):
            res = self.analyzer.analyze_batch([{"filename": "trojan.eml", "bytes": eml}])

        email_res = res["emails"][0]
        self.assertEqual(email_res["verdict"], "HIGH RISK")
        self.assertGreaterEqual(email_res["apk_risk_score"], 70)
        self.assertEqual(email_res["apk_attachments"][0]["family"], "Banking Malware")

    def test_05_email_with_multiple_apk_attachments(self):
        apk_a = b"PK\x03\x04apk-one"
        apk_b = b"PK\x03\x04apk-two"
        eml = build_eml(
            sender="sender@example.com",
            subject="Two builds attached",
            body_text="Please review both files.",
            attachments=[("app1.apk", apk_a), ("app2.apk", apk_b)],
        )
        mocked_analysis = {
            "apk_name": "app.apk",
            "package_name": "com.example.app",
            "permissions": [],
            "all_permissions": ["android.permission.INTERNET"],
            "accessibility_service_detected": False,
            "api_detections": [],
            "api_references": [],
            "iocs": {"urls": [], "upi_ids": [], "account_candidates": []},
            "dex_method_counts": {},
        }
        with patch("email_analyzer.analyze_apk", return_value=mocked_analysis):
            res = self.analyzer.analyze_batch([{"filename": "multi_apk.eml", "bytes": eml}])

        self.assertEqual(res["summary"]["apk_attachments_detected"], 2)
        self.assertEqual(res["summary"]["unique_apk_count"], 2)
        indicators = {i["indicator"] for i in res["emails"][0]["email_indicators"]}
        self.assertIn("multiple_apk_attachments", indicators)

    def test_06_and_07_hundreds_of_emails_and_sha256_deduplication(self):
        sample_apk_bytes = b"PK\x03\x04benign-bulk-campaign-apk" * 512
        eml_template = build_eml(
            sender="Campaign <promo@bulk-deals.com>",
            subject="December Sale Gift App",
            body_text="Claim now while supplies last!",
            attachments=[("gift_app.apk", sample_apk_bytes)],
        )
        batch = [{"filename": f"bulk_{i}.eml", "bytes": eml_template} for i in range(200)]

        mocked_analysis = {
            "apk_name": "gift_app.apk",
            "package_name": "com.example.gift",
            "permissions": [],
            "all_permissions": ["android.permission.INTERNET"],
            "accessibility_service_detected": False,
            "api_detections": [],
            "api_references": [],
            "iocs": {"urls": [], "upi_ids": [], "account_candidates": []},
            "dex_method_counts": {},
        }
        with patch("email_analyzer.analyze_apk", return_value=mocked_analysis) as apk_spy:
            res = self.analyzer.analyze_batch(batch)
            # SHA-256 deduplication must scan the identical APK only once across 200 emails
            self.assertEqual(apk_spy.call_count, 1)

        self.assertEqual(res["summary"]["emails_processed"], 200)
        self.assertEqual(res["summary"]["apk_attachments_detected"], 200)
        self.assertEqual(res["summary"]["unique_apk_count"], 1)
        self.assertEqual(res["summary"]["duplicate_attachments"], 199)
        self.assertTrue(res["prioritized_apks"][0]["is_duplicate"])
        self.assertEqual(res["prioritized_apks"][0]["occurrences"], 200)

    def test_08_malformed_eml_files(self):
        res = self.analyzer.analyze_batch([
            {"filename": "empty.eml", "bytes": b""},
            {"filename": "garbage.eml", "bytes": b"\xff\xfe\x00not-a-valid-mime-email"},
        ])
        self.assertEqual(res["summary"]["emails_processed"], 2)
        for item in res["emails"]:
            self.assertTrue(any(i["indicator"] == "malformed_email" for i in item["email_indicators"]))

    def test_09_oversized_attachment_rejected_safely(self):
        small_limit_cfg = {
            "thresholds": EMAIL_RISK_CONFIG["thresholds"],
            "limits": {
                "max_emails_per_batch": 100,
                "max_eml_bytes": 1024 * 1024,
                "max_attachment_bytes": 100,  # 100 bytes limit for test
            },
            "weights": EMAIL_RISK_CONFIG["weights"],
        }
        analyzer = BulkEmailAnalyzer(quarantine_dir=self.temp_dir.name, config=small_limit_cfg)
        eml = build_eml(
            sender="sender@example.com",
            subject="Big file",
            body_text="Check attached APK.",
            attachments=[("huge.apk", b"PK\x03\x04" + b"A" * 500)],
        )
        res = analyzer.analyze_batch([{"filename": "oversized.eml", "bytes": eml}])
        email_res = res["emails"][0]
        self.assertEqual(email_res["quarantine_status"], "REJECTED_OVERSIZED")
        self.assertEqual(len(email_res["oversized_attachments"]), 1)
        self.assertEqual(res["summary"]["unique_apk_count"], 0)

    def test_10_mixed_batch_prioritization_and_flask_endpoints(self):
        promo = build_eml(
            sender="Shop <deals@shop.com>",
            subject="Weekly newsletter",
            body_text="Check out https://shop.com/catalog",
        )
        phish = build_eml(
            sender='"SBI Alert" <alert@unknown-sender.xyz>',
            subject="Account suspended - verify immediately",
            body_text="Download patch at https://bit.ly/sbi-apk-fix and http://192.0.2.5/patch.apk",
            reply_to="hacker@evil-relay.xyz",
        )
        client = flask_app.app.test_client()

        resp = client.post(
            "/api/email/scan",
            data={
                "files": [
                    (BytesIO(promo), "promo.eml"),
                    (BytesIO(phish), "phish.eml"),
                ]
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["summary"]["emails_processed"], 2)
        self.assertEqual(data["emails"][0]["filename"], "phish.eml")
        self.assertEqual(data["emails"][0]["verdict"], "HIGH RISK")
        self.assertEqual(data["emails"][1]["verdict"], "LOW RISK")

        # GET /api/email/results
        r_results = client.get("/api/email/results")
        self.assertEqual(r_results.status_code, 200)
        self.assertEqual(r_results.get_json()["summary"]["emails_processed"], 2)

        # GET /api/email/report
        r_report = client.get("/api/email/report")
        self.assertEqual(r_report.status_code, 200)
        self.assertIn("attachment", r_report.headers.get("Content-Disposition", ""))
        parsed_report = json.loads(r_report.get_data(as_text=True))
        self.assertEqual(parsed_report["summary"]["emails_processed"], 2)

        # Reject non-.eml extension
        bad_resp = client.post(
            "/api/email/scan",
            data={"files": [(BytesIO(b"hello"), "script.exe")]},
            content_type="multipart/form-data",
        )
        self.assertEqual(bad_resp.status_code, 400)

        # Existing features remain intact
        self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/api/health").status_code, 200)
        self.assertEqual(
            client.post(
                "/api/intercept",
                json={"sender": "A1", "receiver": "B1", "amount": 500, "behavior_events": ["AUTOMATED_OTP"]},
            ).status_code,
            200,
        )
        self.assertEqual(
            client.post(
                "/api/mule-analysis",
                json={"transactions": [{"sender": "A1", "receiver": "M1", "amount": 1000}]},
            ).status_code,
            200,
        )
        self.assertEqual(
            client.post("/api/generate-report", json={"apk_name": "demo.apk"}).status_code,
            200,
        )


if __name__ == "__main__":
    unittest.main()
