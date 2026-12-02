
from androguard.core.apk import APK

print("Reading APK metadata...")

apk = APK("samples/clean_demo.apk")

print("\nPACKAGE NAME:")
print(apk.get_package())

print("\nAPPLICATION PERMISSIONS:")

for permission in sorted(apk.get_permissions()):
    print(permission)

print("\nDEX FILES:")

for dex in apk.get_dex_names():
    print(dex)

print("\nAPK ANALYSIS COMPLETED!")
