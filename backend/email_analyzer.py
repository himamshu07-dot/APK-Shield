import hashlib
import os
import re
import shutil
import sys
import tempfile
import uuid
from collections import Counter
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

from werkzeug.utils import secure_filename

PROJECT_FOLDER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_FOLDER not in sys.path:
    sys.path.insert(0, PROJECT_FOLDER)

from extractor import analyze_apk
from ml_predictor import predict_apk_family
from risk_engine import RiskEngine


EMAIL_RISK_CONFIG = {
    "thresholds": {
        "suspicious": 40,
        "high_risk": 70,
    },
    "limits": {
        "max_emails_per_batch": 500,
        "max_eml_bytes": 25 * 1024 * 1024,
        "max_attachment_bytes": 50 * 1024 * 1024,
    },
    "weights": {
        "sender_domain_mismatch": 20,
        "sender_brand_impersonation": 25,
        "sender_suspicious_tld": 12,
        "urgent_language": 12,
        "suspicious_url": 18,
        "url_shortener": 15,
        "apk_download_url": 25,
        "apk_attachment_present": 4,
        "multiple_apk_attachments": 10,
        "duplicate_apk_hash": 18,
        "repeated_sender_campaign": 10,
        "oversized_attachment": 15,
        "malformed_email": 8,
    },
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "tiny.cc", "shorturl.at", "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".buzz", ".work",
}

URGENT_PHRASES = [
    "limited offer",
    "account suspended",
    "claim now",
    "verify immediately",
    "act now",
    "urgent action",
    "expire today",
    "last chance",
    "update kyc",
    "kyc suspended",
    "unauthorized login",
    "install immediately",
    "security update required",
]

BRAND_KEYWORDS = {
    "hdfc": ["hdfcbank.com", "hdfcbank.net"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "icici": ["icicibank.com"],
    "axis": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "google": ["google.com", "gmail.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "flipkart": ["flipkart.com"],
}

URL_REGEX = re.compile(r"https?://[^\s\"'<>()\[\]]+", re.IGNORECASE)


class _LinkAndTextExtractor(HTMLParser):
    """Extract visible text and href URLs from HTML email bodies without executing anything."""

    def __init__(self):
        super().__init__()
        self.text_parts = []
        self.hrefs = []
        self._skip_depth = 0

    def handle_starttag(self, tag, attrs):
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"}:
            self._skip_depth += 1
            return
        if tag_lower in {"a", "area"}:
            for key, val in attrs:
                if key.lower() == "href" and val:
                    self.hrefs.append(val.strip())

    def handle_endtag(self, tag):
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data):
        if self._skip_depth == 0 and data:
            self.text_parts.append(data)


def _extract_domain(address):
    if not address or "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].strip().lower()


def _safe_quarantine_path(quarantine_dir, filename):
    """Build a sanitized path strictly inside quarantine_dir to prevent path traversal."""
    base_dir = os.path.realpath(quarantine_dir)
    os.makedirs(base_dir, exist_ok=True)
    clean_name = secure_filename(os.path.basename(filename or "attachment.apk")) or "attachment.apk"
    if not clean_name.lower().endswith(".apk"):
        clean_name = f"{clean_name}.apk"
    unique_name = f"{uuid.uuid4().hex}_{clean_name}"
    candidate = os.path.realpath(os.path.join(base_dir, unique_name))
    if not candidate.startswith(base_dir + os.sep):
        raise ValueError("Unsafe quarantine path rejected")
    return candidate, clean_name


def extract_urls(text_body="", html_body=""):
    """Extract unique HTTP/HTTPS URLs from email text and HTML bodies."""
    found = []
    seen = set()
    candidates = list(URL_REGEX.findall(text_body or ""))

    if html_body:
        parser = _LinkAndTextExtractor()
        try:
            parser.feed(html_body)
            parser.close()
        except Exception:
            pass
        candidates.extend(parser.hrefs)
        candidates.extend(URL_REGEX.findall(html_body))

    for raw_url in candidates:
        cleaned = raw_url.rstrip(".,;:!?)")
        if cleaned.lower().startswith(("http://", "https://")) and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return found


def analyze_urls(urls):
    """Inspect extracted URLs statically for shorteners, APK downloads, IP hosts, or suspicious patterns."""
    analyzed = []
    suspicious_count = 0
    has_shortener = False
    has_apk_download = False
    has_other_suspicious = False

    for url in urls:
        reasons = []
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

        if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
            reasons.append("Uses URL shortener that obscures destination")
            has_shortener = True

        if ".apk" in path_and_query or (
            "apk" in path_and_query and any(tok in path_and_query for tok in ("download", "install", "app"))
        ):
            reasons.append("Points to direct or suspected APK download")
            has_apk_download = True

        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            reasons.append("Uses raw IPv4 address instead of domain")
            has_other_suspicious = True

        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            reasons.append("Uses high-abuse top-level domain")
            has_other_suspicious = True

        if "xn--" in host:
            reasons.append("Uses Punycode/IDN hostname (potential lookalike domain)")
            has_other_suspicious = True

        if parsed.scheme.lower() == "http" and (".apk" in path_and_query or reasons):
            reasons.append("Insecure HTTP transport")
            has_other_suspicious = True

        is_suspicious = bool(reasons)
        if is_suspicious:
            suspicious_count += 1

        analyzed.append({
            "url": url,
            "host": host,
            "is_suspicious": is_suspicious,
            "reasons": reasons,
        })

    return {
        "urls": analyzed,
        "total_urls": len(analyzed),
        "suspicious_urls_count": suspicious_count,
        "has_shortener": has_shortener,
        "has_apk_download": has_apk_download,
        "has_other_suspicious": has_other_suspicious,
    }


def parse_eml_bytes(raw_bytes, filename="email.eml"):
    """Safely parse untrusted .eml bytes into headers, text/HTML bodies, URLs, and attachments."""
    warnings = []
    safe_name = secure_filename(os.path.basename(filename or "email.eml")) or "email.eml"

    if not raw_bytes or not raw_bytes.strip():
        return {
            "filename": safe_name,
            "sender": "",
            "sender_display": "",
            "sender_address": "",
            "sender_domain": "",
            "reply_to": "",
            "return_path": "",
            "subject": "(Empty or malformed email)",
            "body_text": "",
            "urls": [],
            "attachments": [],
            "malformed": True,
            "parse_warnings": ["Email file is empty"],
        }

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        return {
            "filename": safe_name,
            "sender": "",
            "sender_display": "",
            "sender_address": "",
            "sender_domain": "",
            "reply_to": "",
            "return_path": "",
            "subject": "(Malformed email)",
            "body_text": "",
            "urls": [],
            "attachments": [],
            "malformed": True,
            "parse_warnings": [f"Failed to parse MIME structure: {exc}"],
        }

    if getattr(msg, "defects", None):
        for defect in msg.defects[:5]:
            warnings.append(str(defect))

    raw_from = str(msg.get("From", "") or "")
    sender_display, sender_address = parseaddr(raw_from)
    sender_address = sender_address.strip().lower()
    sender_domain = _extract_domain(sender_address)

    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "") or ""))
    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "") or ""))

    subject = str(msg.get("Subject", "") or "").strip()
    if not raw_from and not subject and not msg.is_multipart():
        # Check if raw text did not look like RFC 5322 headers at all
        payload_preview = msg.get_payload()
        if isinstance(payload_preview, str) and not msg.keys():
            warnings.append("Missing standard RFC 5322 email headers (From/Subject)")

    plain_parts = []
    html_parts = []
    attachments = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        content_disposition = str(part.get_content_disposition() or "").lower()
        part_filename = part.get_filename()
        content_type = str(part.get_content_type() or "").lower()

        is_attachment = (
            content_disposition == "attachment"
            or bool(part_filename)
            or content_type == "application/vnd.android.package-archive"
        )

        if is_attachment:
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_payload = part.get_payload()
                payload = raw_payload.encode("utf-8", errors="ignore") if isinstance(raw_payload, str) else b""
            attachments.append({
                "filename": part_filename or "unnamed_attachment",
                "content_type": content_type,
                "size_bytes": len(payload),
                "payload": payload,
            })
            continue

        try:
            text = part.get_content()
        except Exception:
            raw_payload = part.get_payload(decode=True) or b""
            text = raw_payload.decode("utf-8", errors="replace") if isinstance(raw_payload, bytes) else str(raw_payload)

        if not isinstance(text, str):
            text = str(text)

        if content_type == "text/html":
            html_parts.append(text)
        else:
            plain_parts.append(text)

    html_combined = "\n".join(html_parts)
    html_text_stripped = ""
    if html_combined:
        parser = _LinkAndTextExtractor()
        try:
            parser.feed(html_combined)
            parser.close()
            html_text_stripped = " ".join(parser.text_parts)
        except Exception:
            html_text_stripped = re.sub(r"<[^>]+>", " ", html_combined)

    body_text = "\n".join(plain_parts + ([html_text_stripped] if html_text_stripped else [])).strip()
    urls = extract_urls(body_text, html_combined)

    malformed = bool(warnings) and (not sender_address or not subject)

    return {
        "filename": safe_name,
        "sender": raw_from or sender_address or "(Unknown sender)",
        "sender_display": sender_display,
        "sender_address": sender_address,
        "sender_domain": sender_domain,
        "reply_to": reply_to_addr.strip().lower(),
        "return_path": return_path_addr.strip().lower(),
        "subject": subject or "(No subject)",
        "body_text": body_text,
        "urls": urls,
        "attachments": attachments,
        "malformed": malformed,
        "parse_warnings": warnings,
    }


def classify_verdict(score, thresholds=None):
    cfg = thresholds or EMAIL_RISK_CONFIG["thresholds"]
    if score >= cfg["high_risk"]:
        return "HIGH RISK"
    if score >= cfg["suspicious"]:
        return "SUSPICIOUS"
    return "LOW RISK"


class BulkEmailAnalyzer:
    """Analyze batches of untrusted .eml files and prioritize malicious APK attachments."""

    def __init__(self, quarantine_dir=None, config=None):
        default_quarantine = (
            os.path.join(tempfile.gettempdir(), "apkshield_quarantine")
            if (os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
            else os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine")
        )
        self.quarantine_dir = quarantine_dir or default_quarantine
        os.makedirs(self.quarantine_dir, exist_ok=True)
        self.config = config or EMAIL_RISK_CONFIG

    def _scan_single_apk(self, apk_path):
        """Run existing static APK analyzer, RiskEngine, and ML classifier on a quarantined APK."""
        analysis = analyze_apk(apk_path)

        engine = RiskEngine()
        engine.analyze_static_report(analysis)

        risk_report = engine.get_report()
        ml_classification = predict_apk_family(analysis, risk_report["risk_score"])
        analysis.pop("dex_method_counts", None)

        return {
            "apk_risk_score": risk_report["risk_score"],
            "apk_verdict": classify_verdict(risk_report["risk_score"], self.config["thresholds"]),
            "findings": risk_report["findings"],
            "family": ml_classification["category"],
            "ml_confidence": ml_classification["confidence"],
            "package_name": analysis.get("package_name"),
            "suspicious_permissions": analysis.get("permissions", []),
            "all_permissions": analysis.get("all_permissions", []),
            "api_references": analysis.get("api_references", []),
            "iocs": analysis.get("iocs", {}),
        }

    def _prepare_batch_quarantine(self, batch_id):
        """Create isolated batch quarantine folder and remove stale older batch folders."""
        base_dir = os.path.realpath(self.quarantine_dir)
        os.makedirs(base_dir, exist_ok=True)
        # Keep only the 3 most recent batch folders so temporary quarantine stays bounded
        existing = sorted(
            [
                os.path.join(base_dir, d)
                for d in os.listdir(base_dir)
                if os.path.isdir(os.path.join(base_dir, d))
            ],
            key=os.path.getmtime,
            reverse=True,
        )
        for old_dir in existing[2:]:
            shutil.rmtree(old_dir, ignore_errors=True)

        batch_dir = os.path.realpath(os.path.join(base_dir, batch_id))
        if not batch_dir.startswith(base_dir + os.sep):
            raise ValueError("Invalid batch quarantine directory")
        os.makedirs(batch_dir, exist_ok=True)
        return batch_dir

    def analyze_batch(self, email_items):
        """
        Analyze a batch of emails: list of dicts {"filename": str, "bytes": bytes}.
        Never executes APKs or opens URLs.
        """
        limits = self.config["limits"]
        weights = self.config["weights"]
        thresholds = self.config["thresholds"]

        if len(email_items) > limits["max_emails_per_batch"]:
            raise ValueError(
                f"Batch exceeds maximum allowed {limits['max_emails_per_batch']} emails"
            )

        batch_id = f"batch_{uuid.uuid4().hex[:12]}"
        batch_quarantine_dir = self._prepare_batch_quarantine(batch_id)

        parsed_emails = []
        sender_counts = Counter()
        hash_counts = Counter()
        apk_cache = {}
        unique_quarantined_paths = {}

        max_apk_bytes = limits["max_attachment_bytes"]
        max_eml_bytes = limits["max_eml_bytes"]

        # Pass 1: Parse emails, quarantine APK attachments safely, compute SHA-256 hashes
        for idx, item in enumerate(email_items):
            raw_bytes = item.get("bytes", b"")
            filename = item.get("filename", f"email_{idx + 1}.eml")

            if len(raw_bytes) > max_eml_bytes:
                parsed = {
                    "filename": secure_filename(os.path.basename(filename)) or f"email_{idx + 1}.eml",
                    "sender": "(Oversized email skipped)",
                    "sender_display": "",
                    "sender_address": "",
                    "sender_domain": "",
                    "reply_to": "",
                    "return_path": "",
                    "subject": "(Oversized .eml file)",
                    "body_text": "",
                    "urls": [],
                    "attachments": [],
                    "malformed": True,
                    "oversized_email": True,
                    "parse_warnings": [f"Email size {len(raw_bytes)} exceeds limit {max_eml_bytes}"],
                }
            else:
                parsed = parse_eml_bytes(raw_bytes, filename)

            if parsed["sender_address"]:
                sender_counts[parsed["sender_address"]] += 1

            processed_apks = []
            oversized_attachments = []

            for att in parsed["attachments"]:
                att_name = att["filename"]
                att_lower = att_name.lower()
                is_apk = (
                    att_lower.endswith(".apk")
                    or att["content_type"] == "application/vnd.android.package-archive"
                )
                if not is_apk:
                    continue

                if att["size_bytes"] > max_apk_bytes:
                    oversized_attachments.append({
                        "filename": secure_filename(os.path.basename(att_name)) or "oversized.apk",
                        "size_bytes": att["size_bytes"],
                        "status": "REJECTED_OVERSIZED",
                    })
                    continue

                sha256 = hashlib.sha256(att["payload"]).hexdigest()
                hash_counts[sha256] += 1

                if sha256 not in unique_quarantined_paths:
                    q_path, clean_apk_name = _safe_quarantine_path(batch_quarantine_dir, att_name)
                    with open(q_path, "wb") as f:
                        f.write(att["payload"])
                    unique_quarantined_paths[sha256] = {
                        "path": q_path,
                        "clean_name": clean_apk_name,
                        "size_bytes": att["size_bytes"],
                    }

                processed_apks.append({
                    "filename": secure_filename(os.path.basename(att_name)) or "attachment.apk",
                    "sha256": sha256,
                    "size_bytes": att["size_bytes"],
                    "quarantine_status": "QUARANTINED",
                })

            parsed["apk_attachments"] = processed_apks
            parsed["oversized_attachments"] = oversized_attachments
            parsed.pop("attachments", None)
            parsed_emails.append(parsed)

        # Pass 2: Scan each unique APK hash once using existing extractor + RiskEngine + ML
        for sha256, meta in unique_quarantined_paths.items():
            try:
                scan_res = self._scan_single_apk(meta["path"])
                scan_res["scan_status"] = "SCANNED"
                scan_res["scan_error"] = None
            except Exception as exc:
                scan_res = {
                    "apk_risk_score": 25,
                    "apk_verdict": "LOW RISK",
                    "findings": [{"category": "APK Parse", "description": f"Unreadable/corrupt APK: {exc}", "weight": 25}],
                    "family": "Unclassified (corrupt APK)",
                    "ml_confidence": 0.0,
                    "package_name": None,
                    "suspicious_permissions": [],
                    "all_permissions": [],
                    "api_references": [],
                    "iocs": {},
                    "scan_status": "ERROR",
                    "scan_error": str(exc),
                }
            apk_cache[sha256] = {
                "sha256": sha256,
                "filename": meta["clean_name"],
                "size_bytes": meta["size_bytes"],
                "quarantine_path": os.path.basename(meta["path"]),
                "quarantine_status": "QUARANTINED",
                "occurrences": hash_counts[sha256],
                "is_duplicate": hash_counts[sha256] > 1,
                **scan_res,
            }

        # Pass 3: Score each email with explainable, non-overlapping rules
        email_results = []
        total_apk_attachments = 0
        total_suspicious_urls = 0

        for idx, parsed in enumerate(parsed_emails):
            url_report = analyze_urls(parsed["urls"])
            total_suspicious_urls += url_report["suspicious_urls_count"]

            email_indicators = []
            added_keys = set()

            def add_indicator(key, label, weight, detail):
                if key in added_keys:
                    return
                added_keys.add(key)
                email_indicators.append({
                    "indicator": key,
                    "label": label,
                    "weight": weight,
                    "detail": detail,
                })

            sender_domain = parsed["sender_domain"]
            reply_domain = _extract_domain(parsed["reply_to"])
            return_domain = _extract_domain(parsed["return_path"])
            display_lower = (parsed["sender_display"] or "").lower()

            if reply_domain and sender_domain and reply_domain != sender_domain:
                add_indicator(
                    "sender_domain_mismatch",
                    "Reply-To domain mismatch",
                    weights["sender_domain_mismatch"],
                    f"From domain ({sender_domain}) differs from Reply-To domain ({reply_domain}).",
                )
            elif return_domain and sender_domain and return_domain != sender_domain:
                add_indicator(
                    "sender_domain_mismatch",
                    "Return-Path domain mismatch",
                    weights["sender_domain_mismatch"],
                    f"From domain ({sender_domain}) differs from Return-Path domain ({return_domain}).",
                )

            for brand, official_domains in BRAND_KEYWORDS.items():
                if brand in display_lower and sender_domain and not any(
                    sender_domain == d or sender_domain.endswith("." + d) for d in official_domains
                ):
                    add_indicator(
                        "sender_brand_impersonation",
                        "Possible sender brand impersonation",
                        weights["sender_brand_impersonation"],
                        f"Display name mentions '{brand}' but sender domain is '{sender_domain}'.",
                    )
                    break

            if sender_domain and any(sender_domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
                add_indicator(
                    "sender_suspicious_tld",
                    "Suspicious sender domain TLD",
                    weights["sender_suspicious_tld"],
                    f"Sender uses high-abuse domain '{sender_domain}'.",
                )

            combined_text = f"{parsed['subject']}\n{parsed['body_text']}".lower()
            matched_urgent = [p for p in URGENT_PHRASES if p in combined_text]
            if matched_urgent:
                add_indicator(
                    "urgent_language",
                    "Urgent or social-engineering phrasing",
                    weights["urgent_language"],
                    f"Matched phrases: {', '.join(matched_urgent[:4])}.",
                )

            if url_report["has_apk_download"]:
                add_indicator(
                    "apk_download_url",
                    "Suspicious APK download URL",
                    weights["apk_download_url"],
                    "Email body contains a direct or suspected APK download link.",
                )
            if url_report["has_shortener"]:
                add_indicator(
                    "url_shortener",
                    "Shortened URL obscures destination",
                    weights["url_shortener"],
                    "Email contains a URL shortener link.",
                )
            if url_report["has_other_suspicious"]:
                add_indicator(
                    "suspicious_url",
                    "Suspicious URL pattern",
                    weights["suspicious_url"],
                    "Email contains raw IP, Punycode, high-abuse TLD, or insecure HTTP link.",
                )

            apks_for_email = []
            max_apk_score = 0
            email_has_duplicate_apk = False
            for att in parsed["apk_attachments"]:
                total_apk_attachments += 1
                cached = apk_cache[att["sha256"]]
                max_apk_score = max(max_apk_score, cached["apk_risk_score"])
                if cached["is_duplicate"]:
                    email_has_duplicate_apk = True
                apks_for_email.append({
                    "filename": att["filename"],
                    "sha256": att["sha256"],
                    "size_bytes": att["size_bytes"],
                    "occurrences_in_batch": cached["occurrences"],
                    "is_duplicate": cached["is_duplicate"],
                    "quarantine_status": cached["quarantine_status"],
                    "apk_risk_score": cached["apk_risk_score"],
                    "apk_verdict": cached["apk_verdict"],
                    "family": cached["family"],
                    "ml_confidence": cached["ml_confidence"],
                    "package_name": cached["package_name"],
                    "findings": cached["findings"],
                    "suspicious_permissions": cached["suspicious_permissions"],
                    "all_permissions": cached["all_permissions"],
                })

            if apks_for_email:
                add_indicator(
                    "apk_attachment_present",
                    "Contains Android APK attachment",
                    weights["apk_attachment_present"],
                    f"Quarantined {len(apks_for_email)} APK attachment(s) for static inspection.",
                )

            if len(apks_for_email) > 1:
                add_indicator(
                    "multiple_apk_attachments",
                    "Multiple APK attachments in one email",
                    weights["multiple_apk_attachments"],
                    f"Email carries {len(apks_for_email)} separate APK files.",
                )

            if email_has_duplicate_apk:
                add_indicator(
                    "duplicate_apk_hash",
                    "Duplicate APK hash across bulk batch",
                    weights["duplicate_apk_hash"],
                    "Identical APK SHA-256 hash appears in multiple emails (campaign pattern).",
                )

            sender_freq = sender_counts.get(parsed["sender_address"], 0)
            if sender_freq >= 3:
                add_indicator(
                    "repeated_sender_campaign",
                    "Repeated messages from same sender",
                    weights["repeated_sender_campaign"],
                    f"Sender appeared {sender_freq} times in this batch.",
                )

            if parsed["oversized_attachments"]:
                add_indicator(
                    "oversized_attachment",
                    "Oversized APK attachment rejected",
                    weights["oversized_attachment"],
                    f"Skipped {len(parsed['oversized_attachments'])} attachment(s) exceeding size limit.",
                )

            if parsed["malformed"]:
                add_indicator(
                    "malformed_email",
                    "Malformed or incomplete email structure",
                    weights["malformed_email"],
                    "; ".join(parsed["parse_warnings"]) or "Email MIME structure had warnings.",
                )

            email_risk_score = min(100, sum(item["weight"] for item in email_indicators))
            apk_risk_score = min(100, max_apk_score)
            combined_threat_score = min(100, email_risk_score + apk_risk_score)
            verdict = classify_verdict(combined_threat_score, thresholds)

            if apks_for_email:
                quarantine_status = "QUARANTINED"
            elif parsed["oversized_attachments"]:
                quarantine_status = "REJECTED_OVERSIZED"
            else:
                quarantine_status = "NONE"

            email_results.append({
                "email_index": idx + 1,
                "filename": parsed["filename"],
                "sender": parsed["sender"],
                "sender_address": parsed["sender_address"],
                "subject": parsed["subject"],
                "email_risk_score": email_risk_score,
                "apk_risk_score": apk_risk_score,
                "combined_threat_score": combined_threat_score,
                "verdict": verdict,
                "quarantine_status": quarantine_status,
                "email_indicators": email_indicators,
                "urls": url_report["urls"],
                "suspicious_urls_count": url_report["suspicious_urls_count"],
                "apk_attachments": apks_for_email,
                "oversized_attachments": parsed["oversized_attachments"],
                "parse_warnings": parsed["parse_warnings"],
                "score_breakdown": {
                    "email_risk_score": email_risk_score,
                    "apk_risk_score": apk_risk_score,
                    "combined_threat_score": combined_threat_score,
                    "formula": "min(100, email_risk_score + apk_risk_score)",
                },
            })

        # Prioritize suspicious & high-risk items first
        email_results.sort(
            key=lambda r: (r["combined_threat_score"], r["apk_risk_score"], r["email_risk_score"]),
            reverse=True,
        )
        for rank, row in enumerate(email_results, start=1):
            row["priority_rank"] = rank

        unique_apks_list = sorted(
            apk_cache.values(),
            key=lambda a: (a["apk_risk_score"], a["occurrences"]),
            reverse=True,
        )

        duplicate_attachments_count = sum(
            max(0, a["occurrences"] - 1) for a in unique_apks_list
        )
        high_risk_emails = sum(1 for r in email_results if r["verdict"] == "HIGH RISK")
        suspicious_emails = sum(1 for r in email_results if r["verdict"] == "SUSPICIOUS")
        low_risk_emails = sum(1 for r in email_results if r["verdict"] == "LOW RISK")

        return {
            "batch_id": batch_id,
            "summary": {
                "emails_processed": len(email_results),
                "apk_attachments_detected": total_apk_attachments,
                "unique_apk_count": len(unique_apks_list),
                "duplicate_attachments": duplicate_attachments_count,
                "suspicious_urls_detected": total_suspicious_urls,
                "high_risk_emails": high_risk_emails,
                "suspicious_emails": suspicious_emails,
                "low_risk_emails": low_risk_emails,
            },
            "thresholds": thresholds,
            "scoring_explanation": (
                "Combined threat score = min(100, email_risk_score + apk_risk_score). "
                "Email risk reflects sender spoofing, urgency, suspicious/APK URLs, campaign repetition, "
                "and duplicate attachment hashes; APK risk reflects RiskEngine static permissions and DEX API findings "
                "without double-counting. Verdicts: LOW RISK (<40), SUSPICIOUS (40-69), HIGH RISK (>=70)."
            ),
            "analysis_disclaimer": (
                "Static analysis only: APKShield never executes, installs, or launches uploaded APKs or opens URLs. "
                "Results prioritize review and do not guarantee detection of all malware."
            ),
            "prioritized_apks": unique_apks_list,
            "emails": email_results,
        }
