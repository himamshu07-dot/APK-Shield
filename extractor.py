
import json
import os
import re
import zipfile
from collections import Counter

from androguard.core.apk import APK
from androguard.core.dex import DEX

try:
    from loguru import logger as _loguru_logger
    _loguru_logger.disable("androguard")
except Exception:
    pass


def analyze_apk(apk_path):

    if not os.path.isfile(apk_path):
        raise FileNotFoundError(f"APK not found: {apk_path}")

    try:
        apk = APK(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError(f"Invalid or corrupted APK archive: {exc}") from exc
    except Exception as exc:
        raise ValueError(f"Failed to parse APK structure: {exc}") from exc

    try:
        dex_files = list(apk.get_all_dex() or [])
    except Exception:
        dex_files = []

    print("APKShield: Analyzing", os.path.basename(apk_path))

    # STEP 1: APK METADATA

    try:
        package_name = apk.get_package() or ""
    except Exception:
        package_name = ""

    # STEP 2: PERMISSION ANALYSIS

    try:
        permissions = apk.get_permissions() or []
    except Exception:
        permissions = []
    all_permissions = sorted(set(permissions))

    monitored_permissions = [
        "android.permission.READ_SMS",
        "android.permission.RECEIVE_SMS",
        "android.permission.SEND_SMS",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.READ_CONTACTS",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_PHONE_STATE"
    ]

    detected_permissions = [
        permission for permission in all_permissions
        if permission in monitored_permissions
    ]

    # ACCESSIBILITY SERVICE DETECTION

    accessibility_service_detected = False

    try:
        manifest = apk.get_android_manifest_xml()
    except Exception:
        manifest = None

    android_permission = (
        "{http://schemas.android.com/apk/res/android}permission"
    )

    if manifest is not None:

        for service in manifest.iter():

            if isinstance(service.tag, str) and service.tag.endswith("service"):

                service_permission = service.get(android_permission)

                if service_permission == (
                    "android.permission.BIND_ACCESSIBILITY_SERVICE"
                ):
                    accessibility_service_detected = True
                    break

    # STEP 3: API ANALYSIS

    suspicious_apis = {
        "sendTextMessage": "SMS",
        "sendMultipartTextMessage": "SMS",
        "getDeviceId": "Device Information",
        "getSubscriberId": "Device Information",
        "exec": "Command Execution",
        "start": "Command Execution",
        "openConnection": "Network Communication",
        "getInputStream": "Network Communication",
        "getOutputStream": "Network Communication",
        "getResponseCode": "Network Communication"
    }

    api_detections = set()

    # STEP 4: API REFERENCE ANALYSIS

    suspicious_references = {
        ("Ljava/lang/Runtime;", "exec"): "Command Execution",
        ("Ljava/lang/ProcessBuilder;", "start"): "Command Execution",
        ("Ljava/net/URL;", "openConnection"): "Network Communication",
        ("Ljava/net/HttpURLConnection;", "getResponseCode"):
            "Network Communication",
        ("Landroid/telephony/SmsManager;", "sendTextMessage"): "SMS",
        ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): "SMS",
        ("Landroid/telephony/TelephonyManager;", "getDeviceId"):
            "Device Information",
        ("Landroid/telephony/TelephonyManager;", "getSubscriberId"):
            "Device Information",
        ("Ldalvik/system/DexClassLoader;", "<init>"): "Dynamic Code Loading",
    }

    reference_detections = set()
    dex_method_counts = Counter()

    for dex_data in dex_files:
        if not dex_data:
            continue
        try:
            dex = DEX(dex_data)
        except Exception:
            continue

        for method in dex.get_methods():

            method_name = method.get_name()

            if method_name in suspicious_apis:

                category = suspicious_apis[method_name]

                api_detections.add(
                    (category, method.get_class_name(), method_name)
                )

        method_ids = dex.get_methods_id_item()
        entries = method_ids.get_obj() if method_ids is not None else []

        for entry in entries:

            class_name = entry.get_class_name()
            method_name = entry.get_name()
            dex_method_counts[method_name] += 1

            signature = (class_name, method_name)

            if signature in suspicious_references:

                category = suspicious_references[signature]

                reference_detections.add(
                    (category, class_name, method_name)
                )

    # STEP 5: IOC EXTRACTION

    all_strings = []

    for dex_data in dex_files:

        text_data = dex_data.decode("latin-1", errors="ignore")

        all_strings.extend(
            re.findall(r'[\x20-\x7E]{4,}', text_data)
        )

    # URL DETECTION

    url_pattern = r'https?://[^\s"\'<>]+'

    urls = set()

    for text in all_strings:

        for url in re.findall(url_pattern, text):

            urls.add(url)

    # UPI DETECTION

    upi_handles = {
        "okaxis", "okhdfcbank", "oksbi", "okicici",
        "ybl", "ibl", "axl", "paytm", "apl", "upi",
        "hdfcbank", "icici", "sbi", "axisbank",
        "kotak", "indus", "barodampay", "pnb",
        "unionbank", "canarabank", "federal", "idfcfirst"
    }

    upi_pattern = (
        r'\b[a-zA-Z0-9._-]{2,256}@([a-zA-Z0-9.-]+)\b'
    )

    upi_ids = set()

    for text in all_strings:

        for match in re.finditer(upi_pattern, text):

            if match.group(1).lower() in upi_handles:

                upi_ids.add(match.group(0))

    # ACCOUNT CANDIDATE DETECTION

    account_pattern = re.compile(
        r'(?i)(?:account(?:\s|_|-)?(?:number|no)?|acct|a/c|beneficiary)'
        r'[^0-9]{0,20}([0-9]{9,18})'
    )

    account_numbers = set()

    for text in all_strings:

        for number in account_pattern.findall(text):

            account_numbers.add(number)

    # STEP 6: GENERATE REPORT

    report = {

        "apk_name": os.path.basename(apk_path),

        "package_name": package_name,

        "permissions": detected_permissions,

        "all_permissions": all_permissions,

        "dex_method_counts": dict(dex_method_counts),

        "accessibility_service_detected":
            accessibility_service_detected,

        "api_detections": [
            {
                "category": category,
                "class": class_name,
                "method": method_name
            }
            for category, class_name, method_name
            in sorted(api_detections)
        ],

        "api_references": [
            {
                "category": category,
                "class": class_name,
                "method": method_name
            }
            for category, class_name, method_name
            in sorted(reference_detections)
        ],

        "iocs": {
            "urls": sorted(urls),
            "upi_ids": sorted(upi_ids),
            "account_candidates": sorted(account_numbers)
        },

        "summary": {
            "total_permissions": len(detected_permissions),
            "total_all_permissions": len(all_permissions),
            "total_api_detections": len(api_detections),
            "total_api_references": len(reference_detections),
            "accessibility_service_detected":
                accessibility_service_detected,
            "total_urls": len(urls),
            "total_upi_ids": len(upi_ids),
            "total_account_candidates": len(account_numbers)
        }
    }

    return report


# STANDALONE TESTING

if __name__ == "__main__":

    apk_path = "samples/clean_demo.apk"

    report = analyze_apk(apk_path)

    os.makedirs("output", exist_ok=True)

    with open("output/apkshield_report.json", "w") as file:

        json.dump(report, file, indent=4)

    print("\nAPKShield report generated successfully!")
    print("Location: output/apkshield_report.json")
