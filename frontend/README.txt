APK SHIELD FRONTEND — QUICK START

1. Extract this ZIP file.
2. Open Visual Studio Code.
3. Click File > Open Folder.
4. Select the extracted "apk_shield_frontend" folder.
5. Open index.html.
6. Install the VS Code extension "Live Server" (by Ritwick Dey).
7. Right-click index.html and choose "Open with Live Server".
8. Your dashboard opens in the browser.

IMPORTANT:
- Chart.js, Vis.js and jsPDF load from online CDNs, so internet is required.
- The dashboard works as a frontend demo without a backend. It starts with sample risk data.
- Real APK scanning requires your teammate's backend running and serving POST /api/scan.
- The frontend sends the selected file as multipart/form-data under the field name "file".
- The Stage 3 demo uses fictional data only. The auto-fill button inserts the sample 123456 into this local demo field. It does not access SMS, a real OTP, a banking app or a transaction.
- The Stage 3 demo posts a JSON event to POST /api/intercept with event_type and elapsed_ms. Confirm these field names with your backend teammate and adjust sendInterceptEvent() if their API expects a different schema.

BACKEND CONNECTION — IMPORTANT TEAM CHECK
Ask the backend teammate:
1. What host and port is the Flask server using?
2. Does POST /api/scan accept multipart/form-data with field name "file"?
3. What exact JSON does it return? Suggested keys used by this UI:
   {
     "verdict": "MALICIOUS",
     "risk_score": 86,
     "family": "Banking malware",
     "suspicious_permissions": ["READ_SMS", "SYSTEM_ALERT_WINDOW"]
   }
4. Does POST /api/intercept accept { "event_type": "simulated_auto_fill", "elapsed_ms": 1234 }? If not, what exact request body and response does it require?

If backend runs on a different port, configure a development proxy or replace the fetch URL with the backend base URL and enable CORS on the backend. Do not expose private backend credentials in frontend code.
