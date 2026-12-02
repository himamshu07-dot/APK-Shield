
from androguard.core.apk import APK

# Step 1: Load APK
apk_path = "samples/clean_demo.apk"

print("APKShield - Permission Detector")
print("--------------------------------")

apk = APK(apk_path)

# Step 2: Extract application permissions
permissions = apk.get_permissions()

# Step 3: Define permissions we want to monitor
dangerous_permissions = {
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "SYSTEM_ALERT_WINDOW",
    "READ_CONTACTS",
    "RECORD_AUDIO",
    "READ_PHONE_STATE"
}

# Step 4: Convert full permission names into short names
detected_permissions = {
    permission.split(".")[-1]
    for permission in permissions
}

# Step 5: Find matching permissions
print("\nDETECTED HIGH-INTEREST PERMISSIONS:")

found = False

for permission in sorted(dangerous_permissions):

    if permission in detected_permissions:

        print("[WARNING]", permission)
        found = True

if not found:
    print("No monitored permissions detected.")

# Step 6: Inspect accessibility service declarations
manifest = apk.get_android_manifest_xml()

namespace = "{http://schemas.android.com/apk/res/android}"

accessibility_found = False

for service in manifest.iter("service"):

    service_permission = service.get(
        namespace + "permission"
    )

    if service_permission == (
        "android.permission.BIND_ACCESSIBILITY_SERVICE"
    ):

        print("[WARNING] Accessibility service declared")
        accessibility_found = True

if not accessibility_found:
    print("No accessibility service declaration detected.")

# Step 7: Display all declared permissions
print("\nALL DECLARED PERMISSIONS:")

for permission in sorted(permissions):
    print(permission)

print("\nPERMISSION ANALYSIS COMPLETED!")
