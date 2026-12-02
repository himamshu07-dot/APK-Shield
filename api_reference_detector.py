
from androguard.core.apk import APK
from androguard.core.dex import DEX
from collections import Counter


# STEP 1: LOAD APK

apk_path = "samples/clean_demo.apk"
apk = APK(apk_path)

print("APKShield - API Reference Detector")
print("-----------------------------------")
print("APK loaded successfully!")


# STEP 2: EXTRACT DEX FILES

print("\nExtracting DEX files...")

dex_files = list(apk.get_all_dex())

print("Total DEX files:", len(dex_files))


# STEP 3: DEFINE MONITORED API REFERENCES

suspicious_apis = {

    ("Landroid/telephony/SmsManager;", "sendTextMessage"): "SMS",

    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): "SMS",

    ("Ljava/lang/Runtime;", "exec"): "Command Execution",

    ("Ljava/lang/ProcessBuilder;", "start"): "Command Execution",

    ("Ljava/net/URL;", "openConnection"): "Network Communication",

    ("Ljava/net/HttpURLConnection;", "connect"): "Network Communication",

    ("Ljava/net/HttpURLConnection;", "getInputStream"): "Network Communication",

    ("Ljava/net/HttpURLConnection;", "getOutputStream"): "Network Communication",

    ("Ljava/net/HttpURLConnection;", "getResponseCode"): "Network Communication"
}


# STEP 4: SCAN METHOD REFERENCES

print("\nScanning API references...")

detected = set()

for index, dex_data in enumerate(dex_files):

    print("Inspecting DEX", index + 1)

    dex = DEX(dex_data)

    method_ids = dex.get_methods_id_item()

    entries = method_ids.get_obj()

    for entry in entries:

        class_name = entry.get_class_name()

        method_name = entry.get_name()

        signature = (class_name, method_name)

        if signature in suspicious_apis:

            category = suspicious_apis[signature]

            detected.add((category, class_name, method_name))


# STEP 5: DISPLAY RESULTS

print("\n========== DETECTION RESULTS ==========")

if detected:

    for category, class_name, method_name in sorted(detected):

        print("[WARNING]", category, ":", class_name, "->", method_name)

else:

    print("No monitored API references detected.")


# STEP 6: CATEGORY-WISE COUNTS

print("\n========== CATEGORY-WISE COUNTS ==========")

category_counts = Counter(item[0] for item in detected)

for category, count in sorted(category_counts.items()):

    print(category, ":", count)


# STEP 7: FINAL SUMMARY

print("\nTotal monitored API references:", len(detected))

print("\nAPI REFERENCE ANALYSIS COMPLETED!")
