
import json
import os
import sys
import tempfile
import uuid

from flask import Flask, request, jsonify, send_from_directory, Response
from flask_cors import CORS
from werkzeug.utils import secure_filename

# -----------------------------------------
# PROJECT PATH
# -----------------------------------------

PROJECT_FOLDER = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)
FRONTEND_FOLDER = os.path.join(PROJECT_FOLDER, "frontend")
if not os.path.isdir(FRONTEND_FOLDER):
    FRONTEND_FOLDER = os.path.join(PROJECT_FOLDER, "public")

sys.path.insert(0, PROJECT_FOLDER)

# -----------------------------------------
# PROJECT MODULES
# -----------------------------------------

from extractor import analyze_apk
from ml_predictor import predict_dynamic, predict_apk_family
from risk_engine import RiskEngine
from behavior_monitor import BehaviorMonitor
from transaction_simulator import TransactionSimulator
from mule_detector import MuleDetector
from report_generator import ReportGenerator
from email_analyzer import BulkEmailAnalyzer, EMAIL_RISK_CONFIG

# -----------------------------------------
# FLASK CONFIGURATION
# -----------------------------------------

app = Flask(
    __name__,
    static_folder=FRONTEND_FOLDER,
    static_url_path=""
)
CORS(app)

behavior_monitor = BehaviorMonitor()
transaction_simulator = TransactionSimulator()
mule_detector = MuleDetector()
report_generator = ReportGenerator()
email_analyzer = BulkEmailAnalyzer()

IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
UPLOAD_FOLDER = os.path.join(tempfile.gettempdir(), "apkshield_uploads")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 150 * 1024 * 1024


@app.errorhandler(413)
def payload_too_large(_err):
    return jsonify({
        "message": "Uploaded file exceeds the 150 MB server limit.",
        "error": "Uploaded file exceeds the 150 MB server limit.",
    }), 413

# Latest APK analysis
latest_apk_risk_report = {
    "risk_score": 0,
    "findings": [],
    "verdict": "NOT_ANALYZED"
}

latest_apk_name = "Unknown APK"

latest_email_scan_result = {
    "batch_id": None,
    "summary": {
        "emails_processed": 0,
        "apk_attachments_detected": 0,
        "unique_apk_count": 0,
        "duplicate_attachments": 0,
        "suspicious_urls_detected": 0,
        "high_risk_emails": 0,
        "suspicious_emails": 0,
        "low_risk_emails": 0,
    },
    "thresholds": EMAIL_RISK_CONFIG["thresholds"],
    "scoring_explanation": "",
    "analysis_disclaimer": (
        "Static analysis only: APKShield never executes uploaded APKs or opens URLs."
    ),
    "prioritized_apks": [],
    "emails": [],
}


# =========================================
# 1. FRONTEND HOME PAGE
# =========================================

@app.route("/", methods=["GET"])
def home():
    index_path = os.path.join(FRONTEND_FOLDER, "index.html")
    if not os.path.isfile(index_path):
        return jsonify({
            "error": "Frontend index.html not found",
            "frontend_folder": FRONTEND_FOLDER,
        }), 500
    return send_from_directory(FRONTEND_FOLDER, "index.html")


@app.route("/style.css", methods=["GET"])
def serve_css():
    return send_from_directory(FRONTEND_FOLDER, "style.css", mimetype="text/css")


@app.route("/app.js", methods=["GET"])
def serve_js():
    return send_from_directory(FRONTEND_FOLDER, "app.js", mimetype="application/javascript")


@app.route("/favicon.ico", methods=["GET"])
def favicon():
    return ("", 204)


# =========================================
# 2. HEALTH CHECK API
# =========================================

@app.route("/api/health", methods=["GET"])
def health():

    return jsonify({
        "project": "APKShield",
        "status": "online"
    })


# =========================================
# 3. STATIC APK ANALYSIS API
# =========================================

@app.route("/api/scan", methods=["POST"])
def scan_apk():

    global latest_apk_risk_report
    global latest_apk_name

    if "file" not in request.files:
        return jsonify({
            "message": "No APK file provided"
        }), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({
            "message": "No file selected"
        }), 400

    orig_name = os.path.basename(file.filename)
    if not orig_name.lower().endswith(".apk"):
        return jsonify({
            "message": "Only APK files are allowed"
        }), 400

    filename = secure_filename(orig_name) or "uploaded.apk"
    if not filename.lower().endswith(".apk"):
        filename = f"{filename}.apk"

    unique_name = f"{uuid.uuid4().hex}_{filename}"

    filepath = os.path.join(
        UPLOAD_FOLDER,
        unique_name
    )

    try:

        file.save(filepath)

        # Static APK analysis
        analysis = analyze_apk(filepath)

        # Risk calculation
        engine = RiskEngine()
        engine.analyze_static_report(analysis)

        risk_report = engine.get_report()

        ml_classification = predict_apk_family(
            analysis,
            risk_report["risk_score"]
        )
        analysis.pop("dex_method_counts", None)

        # Save latest APK risk
        latest_apk_risk_report = risk_report
        latest_apk_name = filename

        return jsonify({

            "message": "APK analysis completed",

            "apk_name": filename,

            "package_name": analysis.get("package_name"),

            "verdict": risk_report["verdict"],

            "risk_score": risk_report["risk_score"],

            "risk_report": risk_report,

            "family": ml_classification["category"],

            "ml_classification": ml_classification,

            "suspicious_permissions": analysis["permissions"],

            "all_permissions": analysis.get("all_permissions", analysis["permissions"]),

            "analysis": analysis

        }), 200

    except ValueError as exc:

        return jsonify({
            "message": str(exc)
        }), 400

    except Exception as exc:

        app.logger.exception("APK analysis failed")

        return jsonify({
            "message": f"APK analysis failed: {exc}"
        }), 500

    finally:

        try:
            if os.path.exists(filepath):
                os.remove(filepath)
        except OSError:
            pass


# =========================================
# 4. DYNAMIC ML PREDICTION API
# =========================================

@app.route("/api/predict-dynamic", methods=["POST"])
def predict_dynamic_api():

    try:

        data = request.get_json()

        if not data or "features" not in data:
            return jsonify({
                "error": "Missing features"
            }), 400

        result = predict_dynamic(
            data["features"]
        )

        return jsonify({

            "status": "success",

            "prediction": result

        }), 200

    except ValueError as e:

        return jsonify({
            "error": str(e)
        }), 400

    except Exception:

        app.logger.exception("ML prediction failed")

        return jsonify({
            "error": "ML prediction failed"
        }), 500


# =========================================
# 5. BEHAVIOR MONITOR API
# =========================================

@app.route("/api/behavior-event", methods=["POST"])
def behavior_event_api():

    try:

        data = request.get_json()

        if not data or "event" not in data:
            return jsonify({
                "error": "Missing behavior event"
            }), 400

        result = behavior_monitor.record_event(
            data["event"]
        )

        engine = RiskEngine()

        engine.analyze_behavior(
            behavior_monitor.get_events()
        )

        risk_report = engine.get_report()

        return jsonify({

            "status": "success",

            "result": result,

            "total_events": len(
                behavior_monitor.get_events()
            ),

            "events": behavior_monitor.get_events(),

            "risk_report": risk_report

        }), 200

    except ValueError as e:

        return jsonify({
            "error": str(e)
        }), 400

    except Exception:

        app.logger.exception("Behavior monitoring failed")

        return jsonify({
            "error": "Behavior monitoring failed"
        }), 500


# =========================================
# 6. TRANSACTION SIMULATOR API
# =========================================

@app.route("/api/transaction", methods=["POST"])
def transaction_api():

    try:

        data = request.get_json()

        if not data:
            return jsonify({
                "error": "Missing transaction data"
            }), 400

        sender = data.get("sender")
        receiver = data.get("receiver")
        amount = data.get("amount")

        if not sender or not receiver or amount is None:
            return jsonify({
                "error": "Missing transaction fields"
            }), 400

        amount = float(amount)

        result = transaction_simulator.create_transaction(
            sender,
            receiver,
            amount
        )

        return jsonify({

            "status": "success",

            "transaction": result,

            "total_transactions": len(
                transaction_simulator.get_transactions()
            )

        }), 200

    except (ValueError, TypeError) as e:

        return jsonify({
            "error": str(e)
        }), 400

    except Exception:

        app.logger.exception("Transaction creation failed")

        return jsonify({
            "error": "Transaction creation failed"
        }), 500


# =========================================
# 7. TRANSACTION INTERCEPTOR API
# =========================================

@app.route("/api/intercept", methods=["POST"])
def intercept_transaction():

    try:

        data = request.get_json()

        if not data:
            return jsonify({
                "error": "Missing transaction data"
            }), 400

        sender = data.get("sender")
        receiver = data.get("receiver")
        amount = data.get("amount")

        events = data.get("behavior_events")
        event_type = data.get("event_type")

        if event_type and not sender and not receiver and amount is None:
            sender = "Demo_User_001"
            receiver = "Demo_UPI_001"
            amount = 1000
            if events is None:
                events = ["AUTOMATED_OTP"] if event_type == "simulated_auto_fill" else []

        if events is None:
            events = []

        if not sender or not receiver or amount is None:
            return jsonify({
                "error": "Missing transaction fields"
            }), 400

        if not isinstance(events, list):
            return jsonify({
                "error": "Behavior events must be a list"
            }), 400

        amount = float(amount)

        if amount <= 0:
            return jsonify({
                "error": "Invalid transaction amount"
            }), 400

        # Static risk
        static_score = latest_apk_risk_report["risk_score"]
        static_findings = latest_apk_risk_report["findings"]

        # Behavioral risk
        engine = RiskEngine()
        engine.analyze_behavior(events)

        behavior_report = engine.get_report()

        behavior_score = behavior_report["risk_score"]
        behavior_findings = behavior_report["findings"]

        # Combined risk
        combined_findings = (
            static_findings + behavior_findings
        )

        combined_score = min(
            100,
            static_score + behavior_score
        )

        if combined_score >= 70:
            decision = "BLOCK"
            verdict = "MALICIOUS"

        elif combined_score >= 40:
            decision = "FLAG"
            verdict = "SUSPICIOUS"

        else:
            decision = "ALLOW"
            verdict = "LOW RISK"

        return jsonify({

            "status": "success",

            "transaction": {
                "sender": sender,
                "receiver": receiver,
                "amount": amount
            },

            "static_risk_score": static_score,
            "behavior_risk_score": behavior_score,
            "combined_risk_score": combined_score,

            "decision": decision,
            "verdict": verdict,

            "risk_report": {
                "risk_score": combined_score,
                "verdict": verdict,
                "total_findings": len(combined_findings),
                "findings": combined_findings
            }

        }), 200

    except (ValueError, TypeError) as e:

        return jsonify({
            "error": str(e)
        }), 400

    except Exception:

        app.logger.exception("Transaction interception failed")

        return jsonify({
            "error": "Transaction interception failed"
        }), 500


# =========================================
# 8. MULE ACCOUNT DETECTION API
# =========================================

@app.route("/api/mule-analysis", methods=["POST"])
def mule_analysis_api():

    try:

        data = request.get_json()

        if not data or "transactions" not in data:
            return jsonify({
                "error": "Missing transactions"
            }), 400

        transactions = data["transactions"]

        if not isinstance(transactions, list):
            return jsonify({
                "error": "Transactions must be a list"
            }), 400

        detector = MuleDetector()

        for transaction in transactions:

            if not isinstance(transaction, dict):
                return jsonify({
                    "error": "Invalid transaction object"
                }), 400

            sender = transaction.get("sender")
            receiver = transaction.get("receiver")
            amount = float(transaction.get("amount", 0))

            detector.add_transaction(
                sender,
                receiver,
                amount
            )

        suspicious_accounts = (
            detector.detect_mule_accounts()
        )

        return jsonify({

            "status": "success",

            "suspicious_accounts": suspicious_accounts,

            "graph": detector.get_graph_data(),

            "total_suspicious_accounts": len(
                suspicious_accounts
            )

        }), 200

    except (ValueError, TypeError) as e:

        return jsonify({
            "error": str(e)
        }), 400

    except Exception:

        app.logger.exception("Mule detection failed")

        return jsonify({
            "error": "Mule detection failed"
        }), 500


# =========================================
# 9. SECURITY REPORT GENERATION API
# =========================================

@app.route("/api/generate-report", methods=["POST"])
def generate_security_report():

    try:

        data = request.get_json()

        if not data:
            return jsonify({
                "error": "Missing report data"
            }), 400

        report = report_generator.generate_report(

            data.get("apk_name", latest_apk_name),

            data.get(
                "static_report",
                latest_apk_risk_report
            ),

            data.get("behavior_report", {
                "risk_score": 0,
                "findings": []
            }),

            data.get("mule_accounts", [])

        )

        return jsonify({

            "status": "success",

            "report": report

        }), 200

    except Exception:

        app.logger.exception("Report generation failed")

        return jsonify({
            "error": "Report generation failed"
        }), 500


# =========================================
# 10. BULK EMAIL THREAT DETECTION APIS
# =========================================

@app.route("/api/email/scan", methods=["POST"])
def scan_bulk_emails():

    global latest_email_scan_result

    uploaded = request.files.getlist("files")
    if not uploaded:
        uploaded = request.files.getlist("file")

    uploaded = [f for f in uploaded if f and f.filename]

    if not uploaded:
        return jsonify({
            "error": "No .eml email files provided"
        }), 400

    email_items = []
    for file in uploaded:
        filename = secure_filename(os.path.basename(file.filename))
        if not filename or not filename.lower().endswith(".eml"):
            return jsonify({
                "error": f"Only .eml files are allowed (got '{file.filename}')"
            }), 400

        raw_bytes = file.read()
        email_items.append({
            "filename": filename,
            "bytes": raw_bytes
        })

    try:
        result = email_analyzer.analyze_batch(email_items)
        latest_email_scan_result = result
        return jsonify({
            "status": "success",
            **result
        }), 200

    except ValueError as e:
        return jsonify({
            "error": str(e)
        }), 400

    except Exception:
        app.logger.exception("Bulk email scan failed")
        return jsonify({
            "error": "Bulk email scan failed"
        }), 500


@app.route("/api/email/results", methods=["GET"])
def get_email_scan_results():

    return jsonify({
        "status": "success",
        **latest_email_scan_result
    }), 200


@app.route("/api/email/report", methods=["GET"])
def download_email_scan_report():

    payload = json.dumps(latest_email_scan_result, indent=2)
    return Response(
        payload,
        mimetype="application/json",
        headers={
            "Content-Disposition": "attachment; filename=apkshield-email-threat-report.json"
        }
    )


# =========================================
# RUN FLASK SERVER
# =========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
