
from androguard.core.apk import APK
from androguard.core.dex import DEX
from collections import Counter


# STEP 1: LOAD APK

apk_path = "samples/clean_demo.apk"

apk = APK(apk_path)

print("APKShield - API Detector")
print("------------------------")
print("APK loaded successfully!")


# STEP 2: EXTRACT DEX FILES

print("\nExtracting DEX files...")

dex_files = list(apk.get_all_dex())

print("Total DEX files:", len(dex_files))


# STEP 3: DEFINE MONITORED API NAMES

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


# STEP 4: SCAN DEX METHODS

print("\nScanning API methods...")

detected = set()

for index, dex_data in enumerate(dex_files):

    print("Inspecting DEX", index + 1)

    dex = DEX(dex_data)

    for method in dex.get_methods():

        method_name = method.get_name()
        class_name = method.get_class_name()

        if method_name in suspicious_apis:

            category = suspicious_apis[method_name]

            detected.add((category, class_name, method_name))


# STEP 5: DISPLAY RESULTS

print("\n========== DETECTION RESULTS ==========")

if detected:

    for category, class_name, method_name in sorted(detected):

        print("[WARNING]", category, ":", class_name, "->", method_name)

else:

    print("No monitored method definitions detected.")


# STEP 6: CATEGORY COUNTS

print("\n========== CATEGORY-WISE COUNTS ==========")

category_counts = Counter(item[0] for item in detected)

for category, count in sorted(category_counts.items()):

    print(category, ":", count)


# STEP 7: FINAL SUMMARY

print("\nTotal monitored methods detected:", len(detected))

print("\nAPI DETECTION COMPLETED!")
