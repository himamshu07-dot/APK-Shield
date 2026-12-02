
import os
import joblib
import numpy as np
import pandas as pd

MODEL_PATH = os.path.join(
    os.path.dirname(__file__),
    "..",
    "ml",
    "saved_model",
    "apkshield_rf_model.pkl"
)

model = joblib.load(MODEL_PATH)

CLASS_NAMES = {
    1: "Adware",
    2: "Banking Malware",
    3: "SMS Malware",
    4: "Riskware",
    5: "Benign"
}

NAME_TO_CLASS_ID = {name: cid for cid, name in CLASS_NAMES.items()}


def predict_dynamic(features):
    if len(features) != 470:
        raise ValueError("Expected exactly 470 features")

    values = np.asarray(features, dtype=float)

    if not np.isfinite(values).all():
        raise ValueError("Features must contain only finite numbers")

    prediction = int(
        model.predict(
            pd.DataFrame(
                values.reshape(1, -1),
                columns=model.feature_names_in_
            )
        )[0]
    )

    return {
        "class_id": prediction,
        "category": CLASS_NAMES[prediction]
    }


def _build_static_rf_vector(analysis):
    """Map DEX method frequencies and static APK signals to the 470 RF model features."""
    method_counts = analysis.get("dex_method_counts", {})
    all_perms = {
        str(p).split(".")[-1]
        for p in analysis.get("all_permissions", analysis.get("permissions", []))
    }
    api_refs = analysis.get("api_references", [])
    api_dets = analysis.get("api_detections", [])

    counts = {feat: float(method_counts.get(feat, 0)) for feat in model.feature_names_in_}

    if {"INTERNET", "ACCESS_NETWORK_STATE"} & all_perms or any(
        d.get("category") == "Network Communication" for d in api_dets
    ):
        counts["NETWORK_ACCESS____"] = max(counts.get("NETWORK_ACCESS____", 0.0), 5.0)

    if {"READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"} & all_perms:
        counts["FS_ACCESS____"] = max(counts.get("FS_ACCESS____", 0.0), 3.0)

    if {"CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "BLUETOOTH"} & all_perms:
        counts["DEVICE_ACCESS_____"] = max(counts.get("DEVICE_ACCESS_____", 0.0), 2.0)

    if {"READ_SMS", "RECEIVE_SMS", "SEND_SMS"} & all_perms or any(
        d.get("category") == "SMS" for d in api_dets
    ):
        counts["SMS_SEND____"] = max(counts.get("SMS_SEND____", 0.0), 6.0)
        counts["ACCESS_PERSONAL_INFO___"] = max(counts.get("ACCESS_PERSONAL_INFO___", 0.0), 5.0)

    if {"READ_CONTACTS", "READ_PHONE_STATE"} & all_perms or any(
        d.get("category") == "Device Information" for d in api_dets
    ):
        counts["ACCESS_PERSONAL_INFO___"] = max(counts.get("ACCESS_PERSONAL_INFO___", 0.0), 4.0)

    if any(r.get("category") == "Command Execution" for r in api_refs):
        counts["EXECUTE_____"] = max(counts.get("EXECUTE_____", 0.0), 4.0)

    matched_features = sum(1 for v in counts.values() if v > 0)
    df = pd.DataFrame([[counts[f] for f in model.feature_names_in_]], columns=model.feature_names_in_)
    return df, matched_features


def predict_apk_family(analysis, risk_score=0):
    """Classify an analyzed APK into one of the 5 ML malware/benign families."""
    df, matched_features = _build_static_rf_vector(analysis)
    raw_probs = model.predict_proba(df)[0]

    class_order = [int(c) for c in model.classes_]
    probs = {cid: float(prob) for cid, prob in zip(class_order, raw_probs)}

    all_perms = {
        str(p).split(".")[-1]
        for p in analysis.get("all_permissions", analysis.get("permissions", []))
    }
    api_dets = analysis.get("api_detections", [])
    api_refs = analysis.get("api_references", [])
    iocs = analysis.get("iocs", {})

    has_sms = bool({"READ_SMS", "RECEIVE_SMS", "SEND_SMS"} & all_perms) or any(
        d.get("category") == "SMS" for d in api_dets
    )
    has_banking_signals = (
        bool(analysis.get("accessibility_service_detected"))
        or "SYSTEM_ALERT_WINDOW" in all_perms
        or bool(iocs.get("upi_ids"))
        or bool(iocs.get("account_candidates"))
    )
    has_exec_or_install = (
        any(r.get("category") == "Command Execution" for r in api_refs)
        or bool({"REQUEST_INSTALL_PACKAGES", "UPDATE_PACKAGES_WITHOUT_USER_ACTION"} & all_perms)
    )

    if risk_score >= 40:
        # Static indicators point to suspicious/malicious behavior; combine ML RF with static family priors.
        weights = dict(probs)
        weights[5] *= 0.25  # Downweight Benign when static risk is elevated
        if has_banking_signals:
            weights[2] += 0.45
        if has_sms:
            weights[3] += 0.45
        if has_exec_or_install:
            weights[4] += 0.30
        if not (has_banking_signals or has_sms or has_exec_or_install):
            weights[1] += 0.30
        total = sum(weights.values()) or 1.0
        probs = {cid: val / total for cid, val in weights.items()}

    best_id = max(probs, key=probs.get)
    confidence = round(probs[best_id] * 100, 1)

    return {
        "class_id": best_id,
        "category": CLASS_NAMES[best_id],
        "confidence": confidence,
        "probabilities": {
            CLASS_NAMES[cid]: round(probs.get(cid, 0.0) * 100, 1)
            for cid in sorted(CLASS_NAMES)
        },
        "matched_features": matched_features,
        "method": "Random Forest ML + Static Feature Mapping"
    }
