import re
from androguard.core.apk import APK# STEP 1: LOAD APK

apk_path = "samples/clean_demo.apk"

apk = APK(apk_path)

print("APKShield - IOC Extractor")
print("-------------------------")
print("APK loaded successfully!")# STEP 2: EXTRACT STRINGS FROM APK

print("\nExtracting APK strings...")

all_strings = []

for dex_data in apk.get_all_dex():

    text_data = dex_data.decode("latin-1", errors="ignore")

    all_strings.extend(
        re.findall(r'[\x20-\x7E]{4,}', text_data)
    )

print("Total strings extracted:", len(all_strings))
# STEP 3: EXTRACT URLs

url_pattern = r'https?://[^\s"\'<>]+'

urls = set()

for text in all_strings:
    matches = re.findall(url_pattern, text)

    for url in matches:
        urls.add(url)

print("\n========== URLS DETECTED ==========")

for url in sorted(urls):
    print(url)

print("Total URLs:", len(urls))
# STEP 4: EXTRACT UPI IDs


# STEP 4: EXTRACT LIKELY UPI IDs

upi_handles = {
    "okaxis", "okhdfcbank", "oksbi", "okicici",
    "ybl", "ibl", "axl", "paytm",
    "apl", "upi", "hdfcbank", "icici",
    "sbi", "axisbank", "kotak", "indus",
    "barodampay", "pnb", "unionbank",
    "canarabank", "federal", "idfcfirst"
}

upi_pattern = r'\b[a-zA-Z0-9._-]{2,256}@([a-zA-Z0-9.-]+)\b'

upi_ids = set()

for text in all_strings:

    matches = re.finditer(upi_pattern, text)

    for match in matches:

        handle = match.group(1).lower()

        if handle in upi_handles:
            upi_ids.add(match.group(0))


print("\n========== LIKELY UPI IDs ==========")

for upi in sorted(upi_ids):
    print(upi)

print("Total likely UPI IDs:", len(upi_ids))

# STEP 5: EXTRACT BANK ACCOUNT-LIKE NUMBERS

# STEP 5: EXTRACT ACCOUNT NUMBER CANDIDATES

account_pattern = re.compile(
    r'(?i)(?:account(?:\s|_|-)?(?:number|no)?|acct|a/c|beneficiary)'
    r'[^0-9]{0,20}([0-9]{9,18})'
)

account_numbers = set()

for text in all_strings:
    matches = account_pattern.findall(text)

    for number in matches:
        account_numbers.add(number)

print("\n========== ACCOUNT NUMBER CANDIDATES ==========")

for number in sorted(account_numbers):
    print(number)

print("Total account candidates:", len(account_numbers))
import re
import json
from androguard.core.apk import APK
# STEP 6: GENERATE IOC REPORT

ioc_report = {
    "apk_name": "clean_demo.apk",

    "urls": sorted(urls),

    "upi_ids": sorted(upi_ids),

    "account_candidates": sorted(account_numbers),

    "summary": {
        "total_urls": len(urls),
        "total_upi_ids": len(upi_ids),
        "total_account_candidates": len(account_numbers)
    }
}

# Save report as JSON

with open("output/ioc_report.json", "w") as file:
    json.dump(ioc_report, file, indent=4)

print("\n========== IOC REPORT ==========")

print("URLs:", len(urls))
print("UPI IDs:", len(upi_ids))
print("Account candidates:", len(account_numbers))

print("\nIOC report saved successfully!")